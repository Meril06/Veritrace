"""Unit tests for the pure analyzers (no database)."""
import hashlib
from email.message import EmailMessage

import pytest

from app.analysis import email_analyzer, file_analyzer, ioc, log_analyzer, url_analyzer
from app.analysis.correlate import correlate


def build_eml(*, from_="Billing <billing@acme.test>", reply_to=None, to="user-001@example.test",
              body="Hello", attachment=None, auth=None, date="Sun, 22 Nov 2026 09:03:00 +0000") -> bytes:
    m = EmailMessage()
    m["From"], m["To"], m["Subject"], m["Date"] = from_, to, "Test subject", date
    if reply_to:
        m["Reply-To"] = reply_to
    if auth:
        m["Authentication-Results"] = auth
    m.set_content(body)
    if attachment:
        name, payload = attachment
        m.add_attachment(payload, maintype="application", subtype="octet-stream", filename=name)
    return m.as_bytes()


def rules(result):
    return {f["rule_id"] for f in result["flags"]}


# ---------- email ----------

def test_email_facts_and_utc_date():
    res = email_analyzer.analyze_email(build_eml(date="Sun, 22 Nov 2026 14:33:00 +0530"))
    assert res["facts"]["from"] == "billing@acme.test"
    assert res["facts"]["date_utc"] == "2026-11-22T09:03:00Z"
    assert res["facts"]["recipients"] == ["user-001@example.test"]


def test_reply_to_mismatch_flagged_and_same_domain_not_flagged():
    assert "R-EMAIL-001" in rules(email_analyzer.analyze_email(build_eml(reply_to="x@other.test")))
    assert "R-EMAIL-001" not in rules(email_analyzer.analyze_email(build_eml(reply_to="help@acme.test")))


def test_attachment_hashed_from_bytes_and_flagged_once():
    payload = b"harmless bytes"
    res = email_analyzer.analyze_email(build_eml(attachment=("Invoice.pdf.exe", payload)))
    att = [o for o in res["observations"] if o["kind"] == "attachment"][0]
    assert att["detail"]["sha256"] == hashlib.sha256(payload).hexdigest()
    flagged = [f for f in res["flags"] if f["rule_id"] == "R-EMAIL-002"]
    assert len(flagged) == 1
    assert "disguised" in flagged[0]["title"] or "executable" in flagged[0]["title"]


def test_plain_pdf_attachment_not_flagged():
    res = email_analyzer.analyze_email(build_eml(attachment=("report.pdf", b"x")))
    assert "R-EMAIL-002" not in rules(res)


def test_auth_failures_are_claims_not_verified():
    res = email_analyzer.analyze_email(build_eml(auth="mx.test; spf=fail; dkim=pass; dmarc=fail"))
    flag = [f for f in res["flags"] if f["rule_id"] == "R-EMAIL-003"][0]
    assert "spf=fail" in flag["description"] and "not independently verified" in flag["description"]
    claims = [o for o in res["observations"] if o["kind"] == "auth_claim"]
    assert all(c["detail"]["verified"] is False for c in claims)


def test_urls_extracted_from_text_and_html():
    m = EmailMessage()
    m["From"], m["To"], m["Date"] = "a@acme.test", "u@example.test", "Sun, 22 Nov 2026 09:03:00 +0000"
    m.set_content("see https://plain.test/a")
    m.add_alternative('<a href="https://html.test/b?x=1&amp;y=2">link</a>', subtype="html")
    urls = email_analyzer.analyze_email(m.as_bytes())["urls"]
    assert "https://plain.test/a" in urls and "https://html.test/b?x=1&y=2" in urls


def test_malformed_email_does_not_crash():
    res = email_analyzer.analyze_email(b"not really an email \xff\xfe")
    assert res["observations"]  # still returns the message observation


# ---------- URL ----------

@pytest.mark.parametrize("url,strong", [
    ("http://203.0.113.9/login", "ip_host"),
    ("https://xn--pypal-4ve.test/", "punycode"),
    ("https://paypal.com@evil.test/", "userinfo"),
    ("https://bit.ly/abc", "shortener"),
    ("https://files.example.zip/a", "risky_tld"),
])
def test_strong_url_flags(url, strong):
    res = url_analyzer.analyze_url(url)
    assert strong in res["strong"]
    assert url_analyzer.url_severity(res) == "medium"


def test_url_severity_tiers():
    assert url_analyzer.url_severity(url_analyzer.analyze_url("https://example.test/news")) is None
    one = url_analyzer.analyze_url("http://example.test/news")
    assert one["weak"] == ["non_https"] and url_analyzer.url_severity(one) == "info"
    two = url_analyzer.analyze_url("http://example.test/login")
    assert url_analyzer.url_severity(two) == "low"


def test_url_never_fetched_and_bad_url_handled():
    res = url_analyzer.analyze_url("http://[::1")
    assert res["parse_error"] is True and url_analyzer.url_severity(res) is None


# ---------- logs ----------

CSV = ("timestamp,src_ip,dst_ip,dst_port,protocol,dns_query,outcome,device,user\n"
       "2026-11-22T09:08:00Z,10.0.0.5,203.0.113.9,8443,tcp,,allowed,device-001,user-001\n"
       "2026-11-22 09:08:30,10.0.0.5,203.0.113.9,8443,tcp,,allowed,device-001,user-001\n"
       "2026-11-22T09:09:00Z,10.0.0.5,203.0.113.9,443,tcp,,allowed,device-001,user-001\n"
       "2026-11-22T09:09:10Z,10.0.0.5,203.0.113.9,443,tcp,,allowed,device-001,user-001\n"
       "not a timestamp,10.0.0.5,203.0.113.9,443,tcp,,allowed,device-001,user-001\n")


def test_parse_ts_variants():
    assert log_analyzer.parse_ts("2026-11-22T09:08:00Z") == "2026-11-22T09:08:00Z"
    assert log_analyzer.parse_ts("2026-11-22 09:08:00") == "2026-11-22T09:08:00Z"
    assert log_analyzer.parse_ts("2026-11-22T14:38:00+05:30") == "2026-11-22T09:08:00Z"
    assert log_analyzer.parse_ts(1795338480) is not None
    assert log_analyzer.parse_ts("garbage") is None and log_analyzer.parse_ts("") is None


def test_log_csv_flags_counts_and_missing_timestamps():
    res = log_analyzer.analyze_log(CSV, ".csv")
    assert res["facts"]["rows"] == 5 and res["facts"]["rows_without_timestamp"] == 1
    assert rules(res) == {"R-NET-002", "R-NET-003"}
    repeated = [f for f in res["flags"] if f["rule_id"] == "R-NET-003"][0]
    assert "5 connections to 203.0.113.9" in repeated["description"]


def test_log_json_shapes_and_mail_client_child():
    text = ('{"events": [{"timestamp": "2026-11-22T09:07:00Z", "device_id": "d1", "user": "u1", '
            '"event": "process_start", "process": "invoice_viewer.exe", "parent": "outlook.exe"}, '
            '{"timestamp": "2026-11-22T09:08:00Z", "device_id": "d1", "event": "process_start", '
            '"process": "chrome.exe", "parent": "outlook.exe"}]}')
    rows, _ = log_analyzer.load_rows(text, ".json")
    assert log_analyzer.looks_like_log(rows)
    res = log_analyzer.analyze_log(text, ".json")
    hits = [f for f in res["flags"] if f["rule_id"] == "R-END-001"]
    assert len(hits) == 1 and "invoice_viewer.exe" in hits[0]["description"]  # chrome.exe is allowed


def test_non_log_csv_is_not_treated_as_log():
    rows, _ = log_analyzer.load_rows("name,age\nann,3\n", ".csv")
    assert not log_analyzer.looks_like_log(rows)


# ---------- indicators and files ----------

def test_extract_iocs_ignores_filenames_and_finds_urls_ips_hashes():
    found = ioc.extract_iocs("open report.csv and setup.exe, visit http://a.example.test/x from 203.0.113.9 "
                             "mail bob@mail.example.test " + "a" * 64)
    assert "report.csv" not in found["domains"] and "setup.exe" not in found["domains"]
    assert "a.example.test" in found["domains"]
    assert found["ips"] == {"203.0.113.9"} and found["hashes"] == {"a" * 64}
    assert "bob@mail.example.test" in found["emails"]


def test_file_analyzer_string_rules_and_mismatch():
    text = "run: powershell -enc AAAA and cmd.exe /c dir"
    res = file_analyzer.analyze_file("note.txt", ".txt", text.encode(), text)
    titles = " ".join(f["title"] for f in res["flags"])
    assert "Encoded PowerShell" in titles and "Command interpreter" in titles
    mismatch = file_analyzer.analyze_file("log.csv", ".csv", b"hello world", "hello world")
    assert "R-FILE-001" not in rules(mismatch)  # plain single-column text is allowed as csv
    bad = file_analyzer.analyze_file("mail.eml", ".eml", b"just words", "just words")
    assert "R-FILE-001" in rules(bad)


def test_yara_status_reports_availability_honestly(monkeypatch):
    status = file_analyzer.yara_status()
    assert set(status) == {"available", "note"}
    monkeypatch.setattr(file_analyzer, "RULES_PATH", file_analyzer.RULES_PATH.with_name("missing.yar"))
    assert file_analyzer.yara_status()["available"] is False
    assert file_analyzer.run_yara(b"anything") == []


@pytest.mark.skipif(not file_analyzer.yara_status()["available"], reason="yara-python not installed")
def test_yara_matches_synthetic_marker():
    res = file_analyzer.analyze_file("m.txt", ".txt", ioc.SYNTHETIC_MARKER, ioc.SYNTHETIC_MARKER.decode())
    assert "R-FILE-002" in rules(res) and res["facts"]["yara_matches"] == ["veritrace_synthetic_marker"]


# ---------- correlation rules ----------

def ob(i, ev, kind, value, ts=None):
    return {"id": f"OB-{i:03d}", "evidence_id": ev, "kind": kind, "value": value, "ts": ts, "detail": {}}


def test_direct_link_requires_two_evidence_items():
    assert correlate([ob(1, "EV-001", "domain", "x.test"), ob(2, "EV-001", "domain", "x.test")]) == []
    links = correlate([ob(1, "EV-001", "domain", "x.test"), ob(2, "EV-002", "domain", "X.TEST")])
    assert [(l["link_type"], l["classification"]) for l in links] == [("direct", "observed")]


def test_timing_alone_never_creates_a_link():
    links = correlate([ob(1, "EV-001", "email_message", "a", "2026-11-22T09:00:00Z"),
                       ob(2, "EV-002", "network_connection", "b", "2026-11-22T09:00:05Z")])
    assert links == []


def test_temporal_link_only_between_already_linked_evidence_and_inside_window():
    base = [ob(1, "EV-001", "domain", "x.test"), ob(2, "EV-002", "domain", "x.test"),
            ob(3, "EV-001", "email_message", "m", "2026-11-22T09:00:00Z"),
            ob(4, "EV-002", "dns_query", "x.test", "2026-11-22T09:05:00Z")]
    kinds = [l["link_type"] for l in correlate(base)]
    assert kinds.count("temporal") == 1
    assert [l["link_type"] for l in correlate(base, window_seconds=60)].count("temporal") == 0


def test_contextual_link_is_inferred():
    links = correlate([ob(1, "EV-001", "user", "user-001"), ob(2, "EV-002", "user", "user-001")])
    assert links[0]["link_type"] == "contextual" and links[0]["classification"] == "inferred"

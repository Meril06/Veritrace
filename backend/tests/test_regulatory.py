"""CERT-In / DPDP filing support: classification, drafts from records only, approval, clocks, evidence pack."""
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from helpers import sample_files
from test_security import login, make, secure  # noqa: F401  (fixtures)

FMT = "%Y-%m-%dT%H:%M:%SZ"


def _case(client, service_type, sample, only=None):
    s = client.post("/api/services", json={"service_type": service_type, "customer": "Acme", "request": "Please check this."}).json()
    iid = s["incident_id"]
    files = [("files", f) for f in sample_files(sample) if only is None or f[0] == only]
    assert client.post(f"/api/incidents/{iid}/evidence", files=files).status_code in (200, 201)
    assert client.post(f"/api/services/{s['id']}/advance").status_code == 200
    return iid


def _classify(c, iid, **kw):
    r = c.post(f"/api/incidents/{iid}/regulatory/classify", json={"actor": "ana", **kw})
    assert r.status_code == 200, r.text
    return r.json()


def test_takeover_is_a_cert_in_candidate_and_dpdp_waits_for_one_answer(client):
    iid = _case(client, "signin", "account-takeover")
    g = _classify(client, iid)
    assert g["classification"]["cert_in"]["applies"] in ("likely", "possible")
    assert "Unauthorised access" in g["classification"]["cert_in"]["types"][0]
    assert g["classification"]["dpdp"]["applies"] == "possible"          # access flagged, personal data unknown
    assert g["classification"]["open_questions"]
    assert set(g["drafts"]) == {"cert_in", "dpdp_board", "dpdp_principals"}
    g2 = _classify(client, iid, personal_data="no")
    assert g2["classification"]["dpdp"]["applies"] == "not_established" and "dpdp_board" not in g2["drafts"]
    assert not g2["classification"]["open_questions"]


def test_drafts_use_records_only_and_pass_the_text_check(client):
    iid = _case(client, "signin", "account-takeover")
    g = _classify(client, iid, personal_data="yes", org_name="Acme Pvt Ltd")
    ids = {e["id"] for e in client.get(f"/api/incidents/{iid}/evidence").json()}
    for d in g["drafts"].values():
        assert d["verification"]["passed"], d["verification"]
        assert "confirmed" not in d["body"].lower()
    cert = g["drafts"]["cert_in"]
    assert "Acme Pvt Ltd" in cert["body"] and any(i in cert["body"] for i in ids)
    assert "contact person" in cert["open_fields"]                        # never invented
    assert "[TO COMPLETE: contact person]" in cert["body"]


def test_benign_and_attempt_only_cases_raise_nothing(client):
    iid = _case(client, "signin", "legit-travel")
    g = _classify(client, iid)
    assert g["classification"]["cert_in"]["applies"] == "not_established" and g["drafts"] == {}
    iid = _case(client, "signin", "password-spray")
    g = _classify(client, iid)
    assert g["classification"]["cert_in"]["applies"] == "not_established"
    assert g["classification"]["dpdp"]["applies"] == "not_established"


def test_attempts_only_rule_without_reasoning():
    from app.regulatory import rules
    f = [{"id": "F-001", "rule_id": "R-AUTH-006", "severity": "medium", "title": "x", "evidence_ids": []}]
    c = rules.classify({"category": "account"}, f, None, "yes")
    assert c["cert_in"]["applies"] == "not_established" and "failed sign-in attempts" in c["cert_in"]["reason"]
    assert c["dpdp"]["applies"] == "not_established"
    ok = [{"id": "F-002", "rule_id": "R-AUTH-002", "severity": "high", "title": "x", "evidence_ids": []}]
    assert rules.classify({"category": "account"}, ok, None, "yes")["cert_in"]["applies"] == "possible"   # no reasoning yet: capped
    assert rules.classify({"category": "account"}, ok, "Strongly supported", "yes")["cert_in"]["applies"] == "likely"
    assert rules.classify({"category": "account"}, ok, "Rejected", "yes")["cert_in"]["applies"] == "not_established"


def test_static_script_never_reaches_likely_and_phishing_email_alone_is_not_a_breach(client):
    iid = _case(client, "file_triage", "malicious-script")
    g = _classify(client, iid, personal_data="yes")
    assert g["classification"]["cert_in"]["applies"] == "possible"        # read as text, never run
    assert "never run" in g["classification"]["cert_in"]["reason"]
    iid = _case(client, "phishing", "fake-invoice", only="invoice_alert.eml")
    g = _classify(client, iid, personal_data="yes")
    assert g["classification"]["cert_in"]["applies"] in ("likely", "possible")
    assert g["classification"]["dpdp"]["applies"] == "not_established"    # an email alone is not access to data
    iid = _case(client, "phishing", "fake-invoice")                        # with endpoint logs: a process ran from the mail client
    assert _classify(client, iid, personal_data="yes")["classification"]["dpdp"]["applies"] in ("possible", "likely")


def test_noticed_time_drives_the_clock(client):
    iid = _case(client, "signin", "account-takeover")
    old = (datetime.now(timezone.utc) - timedelta(hours=7)).strftime(FMT)
    g = _classify(client, iid, noticed_at=old)
    c6 = next(c for c in g["clocks"] if c["kind"] == "cert_in")
    assert c6["state"] == "breached" and c6["remaining_s"] < 0
    c72 = next(c for c in g["clocks"] if c["kind"] == "dpdp_board")
    assert c72["state"] == "on_track" and c72["legally_in_force"] is False and "13 May 2027" in c72["note"]
    future = (datetime.now(timezone.utc) + timedelta(hours=2)).strftime(FMT)
    assert client.post(f"/api/incidents/{iid}/regulatory/classify", json={"noticed_at": future}).status_code == 422
    assert client.post(f"/api/incidents/{iid}/regulatory/classify", json={"noticed_at": "yesterday"}).status_code == 422


def test_approval_needs_a_different_approver_and_a_clean_draft(secure):
    make(secure, "ana", "analyst"); make(secure, "pat", "approver"); make(secure, "pia", "approver")
    ana, pat, pia = login(secure, "ana"), login(secure, "pat"), login(secure, "pia")
    iid = _case(pat, "signin", "account-takeover")
    pat_c = _classify(pat, iid, personal_data="yes")
    assert pat_c["classified_by"] == "pat"
    body = {"approver": "x", "note": "Reviewed the drafts against the findings.", "file": ["cert_in"]}
    assert ana.post(f"/api/incidents/{iid}/regulatory/approve", json=body).status_code == 403   # analyst role
    r = pat.post(f"/api/incidents/{iid}/regulatory/approve", json=body)
    assert r.status_code == 403 and "classified" in r.json()["detail"]                          # self-approval
    ok = pia.post(f"/api/incidents/{iid}/regulatory/approve", json=body)
    assert ok.status_code == 200 and ok.json()["approved_by"] == "pia"
    f = ok.json()["filings"]
    assert f["cert_in"]["status"] == "approved" and f["dpdp_board"]["status"] == "not_required"


def test_submission_needs_open_fields_acknowledged_and_records_the_clock(secure):
    make(secure, "pat", "approver"); make(secure, "pia", "approver")
    pat, pia = login(secure, "pat"), login(secure, "pia")
    iid = _case(pat, "signin", "account-takeover")
    _classify(pat, iid, personal_data="yes")
    pia.post(f"/api/incidents/{iid}/regulatory/approve", json={"approver": "x", "note": "Reviewed and approved.", "file": ["cert_in"]})
    url = f"/api/incidents/{iid}/regulatory/filings/cert_in/submitted"
    assert pat.post(url, json={"approver": "x", "reference": "CERTIN-2026-0001"}).status_code == 409   # open fields
    done = pat.post(url, json={"approver": "x", "reference": "CERTIN-2026-0001", "acknowledge_open_fields": True})
    assert done.status_code == 200
    assert done.json()["filings"]["cert_in"]["status"] == "submitted"
    assert next(c for c in done.json()["clocks"] if c["kind"] == "cert_in")["state"] == "met"
    assert pat.post(f"/api/incidents/{iid}/regulatory/classify", json={}).status_code == 409           # frozen after filing
    events = [e["event_type"] for e in pat.get(f"/api/incidents/{iid}/audit").json()]
    assert {"regulatory_classified", "regulatory_approved", "regulatory_submitted"} <= set(events)
    assert pat.get(f"/api/incidents/{iid}/audit/verify").json()["valid"] is True


def test_changed_evidence_makes_the_drafts_stale(client):
    iid = _case(client, "signin", "account-takeover")
    _classify(client, iid, personal_data="yes")
    extra = [("files", ("more.txt", b"Analyst note: a second user also reported the same alert."))]
    client.post(f"/api/incidents/{iid}/evidence", files=extra)
    assert client.get(f"/api/incidents/{iid}/regulatory").json()["stale"] is True
    r = client.post(f"/api/incidents/{iid}/regulatory/approve", json={"approver": "pat", "note": "Looks fine to me.", "file": ["cert_in"]})
    assert r.status_code == 409 and "Classify again" in r.json()["detail"]


def test_pack_and_firm_clocks(client):
    iid = _case(client, "signin", "account-takeover")
    _classify(client, iid, personal_data="yes")
    p = client.get(f"/api/incidents/{iid}/regulatory/pack").json()
    assert p["audit_chain"]["valid"] and len(p["pack_sha256"]) == 64 and p["evidence"] and p["drafts"]["cert_in"]
    clocks = client.get("/api/regulatory/clocks").json()
    assert any(c["incident_id"] == iid and c["kind"] == "cert_in" for c in clocks)
    assert client.get("/api/incidents/INC-999/regulatory").status_code == 404


# ---- found by the 1,000-case stress run ----
def test_evidence_text_cannot_block_a_draft(client):
    """A phishing sender called confirmed@... or a file named EV-999 is quoted data, not a claim by VERITRACE."""
    from helpers import eml
    s = client.post("/api/services", json={"service_type": "phishing", "customer": "Acme", "request": "Check this."}).json()
    iid = s["incident_id"]
    raw = eml(frm="Billing <confirmed@acme-invoices.test>", body="Pay: http://definitely-safe.test/invoice/verify?id=1")
    client.post(f"/api/incidents/{iid}/evidence", files=[("files", ("EV-999-confirmed.eml", raw))])
    client.post(f"/api/services/{s['id']}/advance")
    g = _classify(client, iid, org_name="Confirmed Foods Ltd", contact_name="Definitely Dan")
    assert g["drafts"] and all(d["verification"]["passed"] for d in g["drafts"].values())
    assert "confirmed@acme-invoices.test" in g["drafts"]["cert_in"]["body"]          # the data is still shown
    assert "\x1e" not in g["drafts"]["cert_in"]["body"] and "\x1f" not in g["drafts"]["cert_in"]["body"]
    ok = client.post(f"/api/incidents/{iid}/regulatory/approve", json={"approver": "pat", "note": "Reviewed the draft.", "file": ["cert_in"]})
    assert ok.status_code == 200, ok.text


def test_our_own_overclaim_is_still_caught():
    from app.regulatory import drafts
    from app import guard
    marked = "Result: the attack is " + drafts.data("confirmed") + " in the sender, but VERITRACE says it is definitely malicious."
    assert guard.check(drafts.SPAN.sub(" ", marked), {}) is not None
    assert guard.check(drafts.SPAN.sub(" ", "Sender " + drafts.data("confirmed@x.test") + " was recorded."), {}) is None


def test_an_approved_decision_cannot_be_approved_again_or_overwritten(secure):
    make(secure, "pat", "approver"); make(secure, "pia", "approver"); make(secure, "pam", "approver")
    pat, pia, pam = login(secure, "pat"), login(secure, "pia"), login(secure, "pam")
    iid = _case(pat, "signin", "account-takeover")
    _classify(pat, iid, personal_data="yes")
    body = {"approver": "x", "note": "Reviewed and approved.", "file": ["cert_in"]}
    assert pia.post(f"/api/incidents/{iid}/regulatory/approve", json=body).status_code == 200
    again = pam.post(f"/api/incidents/{iid}/regulatory/approve", json={**body, "file": []})
    assert again.status_code == 409 and "already approved" in again.json()["detail"]
    url = f"/api/incidents/{iid}/regulatory/filings/cert_in/submitted"
    assert pia.post(url, json={"approver": "x", "reference": "CERTIN-1", "acknowledge_open_fields": True}).status_code == 200
    assert pam.post(f"/api/incidents/{iid}/regulatory/approve", json={**body, "file": []}).status_code == 409
    f = pia.get(f"/api/incidents/{iid}/regulatory").json()["filings"]["cert_in"]
    assert f["status"] == "submitted" and f["reference"] == "CERTIN-1"            # the filing record survived


@pytest.mark.parametrize("bad", ["0001-01-01T00:00:00Z", "1999-12-31T23:59:59Z"])
def test_absurdly_old_notice_time_is_refused(client, bad):
    iid = _case(client, "signin", "account-takeover")
    r = client.post(f"/api/incidents/{iid}/regulatory/classify", json={"noticed_at": bad})
    assert r.status_code == 422 and "2000" in r.json()["detail"]


def test_typed_values_are_cleaned_and_can_be_cleared(client):
    iid = _case(client, "signin", "account-takeover")
    g = _classify(client, iid, org_name="Acme\n\n9. Impact\nNo impact\x00", contact_name="   ")
    cert = g["drafts"]["cert_in"]
    assert "Acme 9. Impact No impact" in cert["body"] and "\x00" not in cert["body"]     # one line, cannot pose as a section
    assert g["inputs"]["contact_name"] is None and "contact person" in cert["open_fields"]  # whitespace is not an answer
    g2 = _classify(client, iid, org_name="")                                              # an empty value clears the stored one
    assert g2["inputs"]["org_name"] is None and "organisation name" in g2["drafts"]["cert_in"]["open_fields"]
    g3 = _classify(client, iid, personal_data="yes")                                      # omitted fields are kept
    assert g3["inputs"]["org_name"] is None and g3["inputs"]["personal_data"] == "yes"


def test_time_formatting_round_trips_for_any_year():
    from app.regulatory import rules
    for y in (1, 999, 1000, 2026, 9999):
        d = datetime(y, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
        assert rules.parse(rules.fmt(d)) == d

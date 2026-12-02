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
    assert "[NOT IN THE EVIDENCE" in cert["body"]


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

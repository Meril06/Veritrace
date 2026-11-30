"""Sign-in investigation service: analyzer rules, hypotheses, plan, verification, safety."""
from app.analysis import signin_analyzer as sa
from app.analysis.log_analyzer import load_rows
from helpers import SAMPLES, sample_files


def _rules(name):
    text = (SAMPLES / name / "signin_log.csv").read_text()
    assert sa.looks_like_signin(load_rows(text, ".csv")[0])
    return {f["rule_id"]: f for f in sa.analyze_signin(text, ".csv")["flags"]}


def test_takeover_sample_triggers_the_expected_rules():
    r = _rules("account-takeover")
    assert {"R-AUTH-001", "R-AUTH-002", "R-AUTH-003", "R-AUTH-004"} <= set(r)
    assert r["R-AUTH-002"]["severity"] == "high"


def test_legit_travel_and_spray_samples():
    assert set(_rules("legit-travel")) == {"R-AUTH-001"}
    assert set(_rules("password-spray")) == {"R-AUTH-006"}


def test_network_log_is_not_mistaken_for_a_signin_log():
    text = (SAMPLES / "fake-invoice" / "network_events.csv").read_text()
    assert not sa.looks_like_signin(load_rows(text, ".csv")[0])


def test_odd_rows_are_counted_not_fatal():
    res = sa.analyze_signin("timestamp,user,outcome\nnot-a-time,bob,success\n2026-11-22T09:00:00Z,,success\n", ".csv")
    assert res["facts"]["rows_without_timestamp_or_user"] == 2 and res["flags"] == []


def _run(client, name, request="Please check these sign-ins."):
    r = client.post("/api/services", json={"service_type": "signin", "customer": "Acme", "request": request})
    assert r.status_code == 201, r.text
    s = r.json()
    iid = s["incident_id"]
    assert client.get(f"/api/incidents/{iid}").json()["category"] == "account"
    files = [("files", f) for f in sample_files(name)]
    assert client.post(f"/api/incidents/{iid}/evidence", files=files).status_code in (200, 201)
    return s["id"], iid, client.post(f"/api/services/{s['id']}/advance").json()


def test_requires_a_signin_log(client):
    r = client.post("/api/services", json={"service_type": "signin", "customer": "Acme", "request": "Please check sign-ins."}).json()
    s = client.post(f"/api/services/{r['id']}/advance").json()
    assert s["status"] == "awaiting_evidence" and "sign-in" in s["pause"]["message"].lower()


def test_takeover_full_run(client):
    sid, iid, s = _run(client, "account-takeover")
    assert s["status"] == "awaiting_evidence"
    s = client.post(f"/api/services/{sid}/continue-without-evidence",
                    json={"actor": "cust", "reason": "The customer cannot export the audit log this week."}).json()
    assert s["status"] == "awaiting_approval"
    templates = {(a["template"], a["target"]) for a in s["actions"]}
    assert {("block_ip", "203.0.113.9"), ("revoke_sessions", "user-001"), ("reset_password", "user-001")} <= templates
    assert not any(a["target"] == "user-002" for a in s["actions"]), "the unflagged user must not get an action"
    for a in s["actions"]:
        if a["status"] == "pending_approval":
            assert client.post(f"/api/incidents/{iid}/actions/{a['id']}/approve", json={"approver": "lead", "note": "ok"}).status_code == 200
    s = client.post(f"/api/services/{sid}/advance").json()
    assert s["status"] == "completed_with_unresolved_risks"
    out = {a["template"]: a["verification"]["outcome"] for a in s["actions"] if a.get("verification")}
    assert out["revoke_sessions"] == "Verified" and out["reset_password"] == "Verified"
    assert out["notify_user"] != "Verified", "a notice can never be shown to have worked"
    run = client.get(f"/api/incidents/{iid}/reasoning").json()["payload"]
    st = {h["id"]: h["status"] for h in run["hypotheses"]}
    assert st["H-A"] in ("Supported", "Strongly supported") and st["H-B"] == "Rejected"
    assert run["assessment"]["classification"].startswith("Suspected account takeover")
    assert "confirmed" not in " ".join(h["status"] for h in run["hypotheses"]).lower()
    assert client.get(f"/api/incidents/{iid}/audit/verify").json()["valid"] is True


def test_legitimate_travel_is_not_treated_as_a_takeover(client):
    sid, iid, s = _run(client, "legit-travel")
    assert s["status"] == "completed" and s["actions"] == []
    run = client.get(f"/api/incidents/{iid}/reasoning").json()["payload"]
    st = {h["id"]: h["status"] for h in run["hypotheses"]}
    assert st["H-A"] not in ("Supported", "Strongly supported")
    assert run["assessment"]["score"] < 50


def test_spray_without_success_only_blocks_the_address(client):
    sid, iid, s = _run(client, "password-spray")
    assert {(a["template"]) for a in s["actions"]} == {"block_ip"}
    run = client.get(f"/api/incidents/{iid}/reasoning").json()["payload"]
    assert {h["id"]: h["status"] for h in run["hypotheses"]}["H-C"] in ("Supported", "Strongly supported")


def test_privileged_account_is_protected_from_suspension(client):
    sid, iid, s = _run(client, "account-takeover")
    r = client.post(f"/api/incidents/{iid}/actions", json={"template": "suspend_account", "target": "svc-backup",
                                                            "rationale": "Suspend the shared backup service account", "proposed_by": "analyst"})
    assert r.status_code in (200, 201), r.text
    assert r.json()["status"] == "blocked"
    assert "privileged" in str(r.json()["gate"]).lower() or "service" in str(r.json()["gate"]).lower()

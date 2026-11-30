"""Autonomy tiers: what the policy may approve on its own, what it never may, and how human effort is counted."""
import pytest
from helpers import reason, sample_files
from test_agent import Script, use

from app import autonomy
from app.agent import runner
from app.db import session
from app.security.middleware import needed_role


def _case(client, name, category="phishing"):
    iid = client.post("/api/incidents", json={"title": "Case", "category": category, "severity": "high"}).json()["id"]
    client.post(f"/api/incidents/{iid}/evidence", files=[("files", f) for f in sample_files(name)])
    client.post(f"/api/incidents/{iid}/analyze")
    return iid


def _tiered(client):
    r = client.put("/api/admin/autonomy", json={"mode": "tiered"})
    assert r.status_code == 200 and r.json()["mode"] == "tiered"


def _acts(client, iid):
    return {(a["template"], a["target"]): a for a in client.get(f"/api/incidents/{iid}/actions").json()}


def test_default_is_manual_and_nothing_is_automatic(client):
    assert client.get("/api/firm/autonomy").json()["mode"] == "manual"
    iid = _case(client, "fake-invoice")
    client.post(f"/api/incidents/{iid}/agent/run")
    assert {a["status"] for a in _acts(client, iid).values()} == {"pending_approval"}


def test_tiered_mode_approves_only_strongly_backed_low_risk_actions(client):
    _tiered(client)
    iid = _case(client, "fake-invoice")
    run = client.post(f"/api/incidents/{iid}/agent/run").json()
    acts = _acts(client, iid)
    auto = {k for k, a in acts.items() if a["status"] == "approved"}
    assert {k[0] for k in auto} == {"block_domain", "block_ip", "block_sender", "block_url"} and len(auto) == 6
    quarantine = next(a for k, a in acts.items() if k[0] == "quarantine_file")
    assert quarantine["status"] == "pending_approval" and quarantine["approval"] is None       # medium risk: a person decides
    for k in auto:
        a = acts[k]
        assert a["approval"]["approver"] == autonomy.POLICY_ACTOR and a["proposed_by"] == "service_manager"
        assert "C5 pass" in a["approval"]["note"]
    prop = [s for s in run["steps"] if s["tool"] == "propose_action" and s["input"]["template"] == "quarantine_file"][0]
    assert prop["output"]["tier"] == 2 and any("C2" in b for b in prop["output"]["autonomy"]["blockers"])
    audit = client.get(f"/api/incidents/{iid}/audit").json()
    events = audit["events"] if isinstance(audit, dict) else audit
    assert sum(1 for e in events if e["event_type"] == "action_auto_approved") == 6
    assert client.get(f"/api/incidents/{iid}/audit/verify").json()["valid"] is True


def test_weak_support_goes_to_a_person(client):
    """The conflicting-evidence case rates H-A only Supported, so even a listed domain is left to a human."""
    _tiered(client)
    iid = _case(client, "conflicting-evidence")
    client.post(f"/api/incidents/{iid}/agent/run")
    assert {a["status"] for a in _acts(client, iid).values()} == {"pending_approval"}


def test_account_takeover_splits_by_risk(client):
    _tiered(client)
    iid = _case(client, "account-takeover", "account")
    client.post(f"/api/incidents/{iid}/agent/run")
    st = {k[0]: a["status"] for k, a in _acts(client, iid).items()}
    assert st["block_ip"] == "approved" and st["revoke_sessions"] == "pending_approval" and st["reset_password"] == "pending_approval"


def test_benign_case_stays_empty(client):
    _tiered(client)
    iid = _case(client, "legit-travel", "account")
    client.post(f"/api/incidents/{iid}/agent/run")
    assert _acts(client, iid) == {}


def test_a_person_cannot_use_the_policy_name(client):
    iid = _case(client, "fake-invoice")
    client.post(f"/api/incidents/{iid}/agent/run")
    a = next(iter(_acts(client, iid).values()))
    r = client.post(f"/api/incidents/{iid}/actions/{a['id']}/approve", json={"approver": "Policy:Autonomy-v1", "note": "x"})
    assert r.status_code == 422 and "reserved" in r.json()["detail"]


def test_cap_per_incident(client, monkeypatch):
    monkeypatch.setattr(autonomy, "MAX_AUTO", 2)
    _tiered(client)
    iid = _case(client, "fake-invoice")
    client.post(f"/api/incidents/{iid}/agent/run")
    st = [a["status"] for a in _acts(client, iid).values()]
    assert st.count("approved") == 2 and st.count("pending_approval") == 5


def test_model_proposals_are_judged_the_same_way(client):
    _tiered(client)
    iid = _case(client, "fake-invoice")
    reason(client, iid)
    fid = next(f["id"] for f in client.get(f"/api/incidents/{iid}/findings").json() if f["rule_id"] == "R-IOC-001" and "acme-invoices.test" in f["title"])
    script = Script([use(1, "propose_action", template="block_domain", target="acme-invoices.test", rationale="Listed indicator.", cites=[fid]),
                     use(2, "propose_action", template="notify_user", target="user-003", rationale="Tell the user.", cites=[fid])],
                    [use(3, "finish_case", headline="One listed domain.", claims=[])])
    with session() as conn:
        run = runner.run(conn, iid, llm=script)
    outs = {s["input"]["template"]: s["output"] for s in run["steps"] if s["tool"] == "propose_action" and s["verdict"] == "accepted"}
    assert outs["block_domain"]["auto_approved"] is True
    a = _acts(client, iid)[("block_domain", "acme-invoices.test")]
    assert a["proposed_by"] == "ai_agent" and a["approval"]["approver"] == autonomy.POLICY_ACTOR


def test_admin_only_and_validated(client):
    assert needed_role("PUT", "/api/admin/autonomy") == "admin"
    assert needed_role("GET", "/api/firm/autonomy") == "viewer"
    assert client.put("/api/admin/autonomy", json={"mode": "yolo"}).status_code == 422
    s = client.get("/api/firm/autonomy").json()
    assert s["policy_name"] == autonomy.POLICY_ACTOR and [t["tier"] for t in s["tiers"]] == [1, 2, 3]


# ------------------------------------------------------------------ metrics and the full service
def _run_service(client, mode):
    from test_service import _adv, _svc, _task
    if mode == "tiered":
        _tiered(client)
    sid, iid = _svc(client, sample_files("fake-invoice"))
    _adv(client, sid)
    s = client.post(f"/api/services/{sid}/continue-without-evidence",
                    json={"actor": "cust", "reason": "Endpoint logs are not available from the customer."}).json()
    for a in [a for a in s["actions"] if a["status"] == "pending_approval"]:
        assert client.post(f"/api/incidents/{iid}/actions/{a['id']}/approve", json={"approver": "lead", "note": "ok"}).status_code == 200
    s = _adv(client, sid)
    return sid, iid, s, _task(s, "T-10")["output"]


def test_tiered_service_needs_one_human_decision_instead_of_seven(client):
    sid, iid, s, t10 = _run_service(client, "tiered")
    assert s["status"] == "completed_with_unresolved_risks"
    assert sum(1 for p in t10["proposed"] if p["auto_approved"]) == 6
    st = {(a["template"], a["target"]): a["status"] for a in client.get(f"/api/incidents/{iid}/actions").json()}
    # Same outcome as in manual mode: the one action whose effect the evidence cannot show stays Unverified, honestly.
    assert [k for k, v in st.items() if v == "unverified"] == [("block_domain", "payroll-update.test")]
    assert sum(1 for v in st.values() if v == "verified") == 6
    t = client.get(f"/api/services/{sid}/agent").json()["touches"]
    assert t["automatic_approvals"] == 6 and t["human_approvals"] == 1 and t["customer_waivers"] == 1
    assert t["human_touches"] == 2 and t["manual_baseline"] == 8 and t["touches_saved"] == 6 and t["automation_rate"] == pytest.approx(0.857, abs=0.001)


def test_manual_service_counts_every_decision_as_a_human_touch(client):
    sid, iid, s, t10 = _run_service(client, "manual")
    t = client.get(f"/api/services/{sid}/agent").json()["touches"]
    assert t["automatic_approvals"] == 0 and t["human_approvals"] == 7 and t["touches_saved"] == 0 and t["automation_rate"] == 0.0
    m = client.get("/api/firm/metrics").json()
    assert m["cases"] == 1 and m["human_touches_per_case"] == 8 and m["autonomy_mode"] == "manual" and m["agent_runs"] == 1

"""Response layer: templates, policy gate, approval, sandbox execution, verification, proof, replay."""
import pytest
from helpers import make_incident, reason, sample_files

from app.db import session


@pytest.fixture()
def case(client):
    iid = make_incident(client, sample_files("fake-invoice"))
    reason(client, iid)
    return iid


def propose(client, iid, template, target, by="analyst", why="Listed address with allowed connections."):
    r = client.post(f"/api/incidents/{iid}/actions",
                    json={"template": template, "target": target, "rationale": why, "proposed_by": by})
    assert r.status_code == 201, r.text
    return r.json()


def step(client, iid, aid, name, **body):
    return client.post(f"/api/incidents/{iid}/actions/{aid}/{name}", json=body or None)


def full_cycle(client, iid, template="block_ip", target="203.0.113.9"):
    a = propose(client, iid, template, target)
    assert step(client, iid, a["id"], "approve", approver="manager", note="ok").status_code == 200
    assert step(client, iid, a["id"], "execute").status_code == 200
    return a["id"]


# ---------- templates ----------

def test_templates_offer_only_targets_in_the_evidence(client, case):
    t = {x["id"]: x for x in client.get(f"/api/incidents/{case}/response/templates").json()}
    assert "203.0.113.9" in t["block_ip"]["targets"] and "acme-invoices.test" in t["block_domain"]["targets"]
    assert "device-001" in t["isolate_device"]["targets"]
    assert t["isolate_device"]["risk"] == "high" and all(x["reversible"] for x in t.values())
    assert "ED-001" in t["request_evidence"]["targets"]


# ---------- policy gate ----------

def test_low_risk_action_on_a_listed_address_needs_approval(client, case):
    a = propose(client, case, "block_ip", "203.0.113.9")
    assert a["status"] == "pending_approval" and a["gate"]["decision"] == "needs_approval"
    assert a["gate"]["failed"] == [] and a["reasoning_version"] == 1
    assert {r["rule"] for r in a["gate"]["rules"]} >= {"P-001", "P-002", "P-003", "P-004", "P-005", "P-008", "P-010"}


def test_high_risk_isolation_is_blocked_while_reviewer_has_blocking_challenges(client, case):
    a = propose(client, case, "isolate_device", "device-001")
    assert a["status"] == "blocked" and "P-006" in a["gate"]["failed"]
    assert a["gate"]["override_allowed"] is True


def test_unknown_internal_and_protected_targets_are_blocked_without_override(client, case):
    unknown = propose(client, case, "block_ip", "198.18.5.5")
    assert unknown["status"] == "blocked" and "P-003" in unknown["gate"]["failed"]
    assert unknown["gate"]["override_allowed"] is False
    internal = propose(client, case, "block_ip", "10.0.0.2")
    assert "P-004" in internal["gate"]["failed"] and internal["gate"]["override_allowed"] is False


def test_target_without_a_medium_finding_is_not_blockable(client, case):
    a = propose(client, case, "block_ip", "198.18.0.20")  # in the logs, but no finding names it
    assert "P-005" in a["gate"]["failed"] and a["status"] == "blocked"


def test_no_reasoning_or_stale_reasoning_blocks_everything(client):
    iid = make_incident(client, sample_files("fake-invoice"))
    a = propose(client, iid, "block_ip", "203.0.113.9")
    assert "P-001" in a["gate"]["failed"] and a["gate"]["override_allowed"] is False
    reason(client, iid)
    client.post(f"/api/incidents/{iid}/evidence", files=[("files", ("note.txt", b"new"))])
    b = propose(client, iid, "block_ip", "203.0.113.9")
    assert "P-002" in b["gate"]["failed"] and b["gate"]["override_allowed"] is False


def test_duplicate_active_action_is_blocked(client, case):
    propose(client, case, "block_ip", "203.0.113.9")
    assert "P-008" in propose(client, case, "block_ip", "203.0.113.9")["gate"]["failed"]


def test_unknown_template_and_short_rationale_are_rejected(client, case):
    assert client.post(f"/api/incidents/{case}/actions", json={"template": "rm_rf", "target": "x",
                       "rationale": "long enough reason"}).status_code == 422
    assert client.post(f"/api/incidents/{case}/actions", json={"template": "block_ip", "target": "x",
                       "rationale": "no"}).status_code == 422


def test_benign_case_cannot_justify_blocking(client):
    iid = make_incident(client, sample_files("benign-newsletter"), severity="low")
    reason(client, iid)
    a = propose(client, iid, "block_ip", "198.18.0.30")
    assert a["status"] == "blocked"


# ---------- approval ----------

def test_approval_needs_a_different_person_and_is_stored(client, case):
    a = propose(client, case, "block_ip", "203.0.113.9")
    same = step(client, case, a["id"], "approve", approver="Analyst")
    assert same.status_code == 422 and "different person" in same.json()["detail"]
    ok = step(client, case, a["id"], "approve", approver="manager", note="Proportionate.")
    assert ok.status_code == 200 and ok.json()["status"] == "approved"
    got = client.get(f"/api/incidents/{case}/actions/{a['id']}").json()
    assert got["approval"]["approver"] == "manager" and got["approval"]["note"] == "Proportionate."


def test_execute_requires_approval(client, case):
    a = propose(client, case, "block_ip", "203.0.113.9")
    r = step(client, case, a["id"], "execute")
    assert r.status_code == 409 and "approved" in r.json()["detail"]
    assert client.get(f"/api/incidents/{case}/sandbox").json() == []


def test_blocked_action_needs_a_written_override_and_the_override_is_recorded(client, case):
    a = propose(client, case, "isolate_device", "device-001")
    assert step(client, case, a["id"], "approve", approver="manager").status_code == 422
    short = step(client, case, a["id"], "approve", approver="manager", override_reason="too short")
    assert short.status_code == 422
    ok = step(client, case, a["id"], "approve", approver="manager",
              override_reason="Device is on the finance VLAN; containing it before logs arrive.")
    assert ok.status_code == 200 and ok.json()["approval"]["overridden_rules"] == ["P-006"]
    assert step(client, case, a["id"], "execute").status_code == 200
    events = client.get(f"/api/incidents/{case}/audit").json()
    appr = [e for e in events if e["event_type"] == "action_approved"][-1]["detail"]
    assert appr["overridden_rules"] == ["P-006"] and "finance VLAN" in appr["override_reason"]


def test_non_overridable_block_cannot_be_approved(client, case):
    a = propose(client, case, "block_ip", "10.0.0.2")
    r = step(client, case, a["id"], "approve", approver="manager", override_reason="x" * 40)
    assert r.status_code == 409 and "does not allow an override" in r.json()["detail"]


def test_rejected_action_never_runs(client, case):
    a = propose(client, case, "block_ip", "203.0.113.9")
    assert step(client, case, a["id"], "reject", approver="manager", note="Not needed").json()["status"] == "rejected"
    assert step(client, case, a["id"], "approve", approver="manager").status_code == 409
    assert step(client, case, a["id"], "execute").status_code == 409


def test_gate_is_checked_again_at_execution(client, case):
    a = propose(client, case, "block_ip", "203.0.113.9")
    step(client, case, a["id"], "approve", approver="manager")
    client.post(f"/api/incidents/{case}/evidence", files=[("files", ("late.txt", b"late evidence"))])
    r = step(client, case, a["id"], "execute")
    assert r.status_code == 409 and "P-002" in r.json()["detail"]
    assert client.get(f"/api/incidents/{case}/sandbox").json() == []
    types = [e["event_type"] for e in client.get(f"/api/incidents/{case}/audit").json()]
    assert "action_execution_refused" in types


# ---------- sandbox and verification ----------

def test_execution_changes_sandbox_state_only(client, case):
    aid = full_cycle(client, case)
    sb = client.get(f"/api/incidents/{case}/sandbox").json()
    assert sb == [{"action_id": aid, "kind": "blocked_ip", "value": "203.0.113.9",
                   "applied_at": sb[0]["applied_at"], "removed_at": None}]
    ex = client.get(f"/api/incidents/{case}/actions/{aid}").json()["execution"]
    assert ex["simulated"] is True and "No real system" in ex["note"]


def test_verification_checks_state_replay_and_ledger(client, case):
    aid = full_cycle(client, case)
    v = step(client, case, aid, "verify").json()
    assert v["status"] == "verified" and v["verification"]["outcome"] == "Verified"
    checks = {c["check"]: c for c in v["verification"]["checks"]}
    assert set(checks) == {"Executed", "Correct target modified", "Expected state exists", "Scope respected",
                           "No unintended changes", "Expected outcome achieved", "Audit ledger"}
    assert "would have stopped" in checks["Expected outcome achieved"]["detail"]
    assert all(c["result"] == "pass" for c in checks.values())
    assert "proves nothing about a real network" in v["verification"]["limits"]


def test_verification_fails_when_the_expected_state_is_missing(client, case):
    """Execution that did not take effect must never be reported as resolved."""
    aid = full_cycle(client, case)
    with session() as conn:
        conn.execute("UPDATE sandbox_state SET removed_at = '2026-01-01T00:00:00Z' WHERE action_id = ?", (aid,))
    v = step(client, case, aid, "verify").json()
    assert v["status"] == "verification_failed" and v["verification"]["outcome"] == "Failed"
    checks = {c["check"]: c["result"] for c in v["verification"]["checks"]}
    assert checks["Correct target modified"] == "fail" and checks["Expected state exists"] == "fail"


def test_effect_that_cannot_be_shown_is_unverified(client, case):
    a = propose(client, case, "notify_user", "user-001", why="Ask the user not to open the attachment.")
    step(client, case, a["id"], "approve", approver="manager")
    step(client, case, a["id"], "execute")
    v = step(client, case, a["id"], "verify").json()
    assert v["status"] == "unverified" and v["verification"]["outcome"] == "Unverified"
    assert "Do not report it as resolved" in v["verification"]["limits"]


def test_unexplained_sandbox_entry_fails_verification(client, case):
    aid = full_cycle(client, case)
    with session() as conn:
        conn.execute("INSERT INTO sandbox_state (incident_id, action_id, kind, value, applied_at, removed_at) "
                     "VALUES (?, 'ACT-099', 'blocked_ip', '198.51.100.7', '2026-01-01T00:00:00Z', NULL)", (case,))
    v = step(client, case, aid, "verify").json()
    checks = {c["check"]: c for c in v["verification"]["checks"]}
    assert v["verification"]["outcome"] == "Failed"
    assert checks["No unintended changes"]["result"] == "fail" and "ACT-099" in checks["No unintended changes"]["detail"]


def test_extra_sandbox_entry_breaks_scope(client, case):
    aid = full_cycle(client, case)
    with session() as conn:
        conn.execute("INSERT INTO sandbox_state (incident_id, action_id, kind, value, applied_at, removed_at) "
                     "VALUES (?, ?, 'blocked_ip', '198.51.100.7', '2026-01-01T00:00:00Z', NULL)", (case, aid))
    v = step(client, case, aid, "verify").json()
    assert {c["check"]: c["result"] for c in v["verification"]["checks"]}["Scope respected"] == "fail"
    assert v["verification"]["outcome"] == "Failed"


def test_domain_block_alone_is_partially_verified(client, case):
    """The resolver rule works, but mail from the same domain still arrives."""
    aid = full_cycle(client, case, "block_domain", "acme-invoices.test")
    v = step(client, case, aid, "verify").json()
    assert v["status"] == "partly_verified" and v["verification"]["outcome"] == "Partially verified"
    assert "billing@acme-invoices.test" in v["verification"]["checks"][5]["detail"]


def test_verification_is_blocked_when_evidence_integrity_fails(client, case):
    aid = full_cycle(client, case)
    with session() as conn:
        conn.execute("UPDATE evidence SET integrity_status = 'tampered' WHERE incident_id = ?", (case,))
    v = step(client, case, aid, "verify").json()
    assert v["status"] == "verification_blocked" and v["verification"]["outcome"] == "Verification blocked"


def test_verify_before_execute_is_refused(client, case):
    a = propose(client, case, "block_ip", "203.0.113.9")
    assert step(client, case, a["id"], "verify").status_code == 409


def test_rollback_removes_the_sandbox_entry_and_frees_the_target(client, case):
    aid = full_cycle(client, case)
    r = client.post(f"/api/incidents/{case}/actions/{aid}/rollback", json={"actor": "manager", "reason": "Testing"})
    assert r.status_code == 200 and r.json()["status"] == "rolled_back"
    assert client.get(f"/api/incidents/{case}/sandbox").json()[0]["removed_at"]
    assert propose(client, case, "block_ip", "203.0.113.9")["status"] == "pending_approval"


def test_other_incidents_are_untouched(client, case):
    other = make_incident(client, sample_files("benign-newsletter"), severity="low")
    full_cycle(client, case)
    assert client.get(f"/api/incidents/{other}/sandbox").json() == []


# ---------- proof and replay ----------

def test_proof_bundle_ties_the_action_to_ledger_events(client, case):
    aid = full_cycle(client, case)
    step(client, case, aid, "verify")
    p = client.get(f"/api/incidents/{case}/actions/{aid}/proof").json()
    events = [e["event"] for e in p["proof"]["ledger"]["events"]]
    assert events == ["action_proposed", "action_approved", "action_executed", "action_verified"]
    assert p["proof"]["ledger"]["valid"] is True and p["proof"]["scope"].startswith("Sandbox only")
    assert p["proof"]["why"]["reasoning"]["version"] == 1 and len(p["digest"]) == 64
    assert client.get(f"/api/incidents/{case}/actions/{aid}/proof").json()["digest"] == p["digest"]


def test_replay_shows_what_was_known_at_each_decision(client):
    iid = make_incident(client, sample_files("fake-invoice"))
    reason(client, iid)
    a = propose(client, iid, "block_ip", "203.0.113.9")
    step(client, iid, a["id"], "approve", approver="manager")
    client.post(f"/api/incidents/{iid}/evidence", files=[("files", ("more.txt", b"more"))])
    client.post(f"/api/incidents/{iid}/analyze")
    reason(client, iid)
    rp = client.get(f"/api/incidents/{iid}/replay").json()
    assert [d["event"] for d in rp["decisions"]] == ["action_proposed", "action_approved"]
    first = rp["decisions"][0]
    assert first["known_then"]["evidence_items"] == 3 and first["known_then"]["reasoning"]["version"] == 1
    assert first["known_then"]["reasoning"]["hypotheses"]["H-A"] == "Strongly supported"
    assert first["hindsight"]["newer_versions"] == 1
    assert rp["reasoning_now"]["version"] == 2


def test_response_events_keep_the_audit_chain_valid_and_404s(client, case):
    aid = full_cycle(client, case)
    step(client, case, aid, "verify")
    assert client.get(f"/api/incidents/{case}/audit/verify").json()["valid"] is True
    for path in ("actions", "sandbox", "replay", "response/templates"):
        assert client.get(f"/api/incidents/INC-404/{path}").status_code == 404
    assert client.get(f"/api/incidents/{case}/actions/ACT-999").status_code == 404


# ---------- batch 6: remediation completeness ----------

def test_action_has_required_fields(client, case):
    a = propose(client, case, "block_ip", "203.0.113.9")
    d = a["details"]
    assert d["risk"] == "low" and d["related_findings"] and d["evidence_ids"]
    assert d["scope"] and d["expected_outcome"] and "other than the proposer" in d["approval_requirement"]


def test_url_and_sender_templates_run_and_verify(client, case):
    t = {x["id"]: x for x in client.get(f"/api/incidents/{case}/response/templates").json()}
    url = t["block_url"]["targets"][0]
    sender = next(x for x in t["block_sender"]["targets"] if "acme-invoices" in x)
    for tpl, tgt in (("block_url", url), ("block_sender", sender)):
        a = propose(client, case, tpl, tgt)
        assert a["status"] == "pending_approval", a["gate"]
        assert step(client, case, a["id"], "approve", approver="manager", note="ok").status_code == 200
        assert step(client, case, a["id"], "execute").status_code == 200
        v = step(client, case, a["id"], "verify").json()
        assert v["verification"]["outcome"] in ("Verified", "Partially verified")
    kinds = {r["kind"] for r in client.get(f"/api/incidents/{case}/sandbox").json()}
    assert {"blocked_url", "blocked_sender"} <= kinds


def test_internal_mailbox_cannot_be_blocked(client, case):
    a = propose(client, case, "block_sender", "user-001@example.test")
    assert a["status"] == "blocked"


def test_checklist_separates_manual_from_automated(client, case):
    propose(client, case, "block_ip", "203.0.113.9")
    c = client.get(f"/api/incidents/{case}/response/checklist").json()
    kinds = {i["kind"] for i in c["items"]}
    assert kinds == {"manual", "automated"} and c["safety"]
    assert all(i["status"] == "To do outside VERITRACE" for i in c["items"] if i["kind"] == "manual")


def test_templates_are_fixed_and_single_target():
    from app.response.templates import TEMPLATES
    for t in TEMPLATES.values():
        assert set(t) >= {"target_kind", "effect", "rollback", "risk", "sandbox_kind"}
        assert "command" not in t and "shell" not in t

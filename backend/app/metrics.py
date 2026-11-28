"""How much of the work the firm's agent did and how much a person had to do. Read from stored records only.

A human touch is a decision only a person can make: approving or rejecting an action, or the customer waiving missing
evidence. An automatic approval is a policy approval (see autonomy.py). `manual_baseline` is what the same case would
have needed with every action decided by a person.
"""
import json

from . import autonomy


def case_touches(conn, incident_id: str, waived: bool = False) -> dict:
    rows = conn.execute("SELECT event_type, actor FROM audit_events WHERE incident_id = ? "
                        "AND event_type IN ('action_approved', 'action_rejected', 'action_auto_approved')", (incident_id,)).fetchall()
    auto = sum(1 for r in rows if r["event_type"] == "action_auto_approved")
    human_ok = sum(1 for r in rows if r["event_type"] == "action_approved" and not r["actor"].startswith("policy:"))
    human_no = sum(1 for r in rows if r["event_type"] == "action_rejected")
    decisions = auto + human_ok + human_no
    touches = human_ok + human_no + (1 if waived else 0)
    baseline = decisions + (1 if waived else 0)
    return {"automatic_approvals": auto, "human_approvals": human_ok, "human_rejections": human_no,
            "customer_waivers": 1 if waived else 0, "human_touches": touches, "manual_baseline": baseline,
            "touches_saved": baseline - touches, "action_decisions": decisions,
            "automation_rate": round(auto / decisions, 3) if decisions else None}


def firm_metrics(conn) -> dict:
    svcs = [dict(r) for r in conn.execute("SELECT id, incident_id, status, waiver FROM services")]
    per = [case_touches(conn, s["incident_id"], bool(s["waiver"])) for s in svcs]
    tot = {k: sum(p[k] for p in per) for k in ("automatic_approvals", "human_approvals", "human_rejections", "customer_waivers",
                                              "human_touches", "manual_baseline", "touches_saved", "action_decisions")}
    done = [s for s in svcs if s["status"].startswith("completed")]
    runs = [dict(r) for r in conn.execute("SELECT mode, stats FROM agent_runs")]
    stats = [json.loads(r["stats"] or "{}") for r in runs]
    n = len(svcs)
    return {"autonomy_mode": autonomy.get_mode(conn), "cases": n, "cases_completed": len(done),
            **tot,
            "human_touches_per_case": round(tot["human_touches"] / n, 2) if n else None,
            "manual_touches_per_case": round(tot["manual_baseline"] / n, 2) if n else None,
            "automation_rate": round(tot["automatic_approvals"] / tot["action_decisions"], 3) if tot["action_decisions"] else None,
            "agent_runs": len(runs), "agent_runs_with_model": sum(1 for r in runs if r["mode"].startswith("llm")),
            "claims_verified": sum(s.get("claims_verified", 0) for s in stats), "claims_rejected": sum(s.get("claims_rejected", 0) for s in stats),
            "proposals_refused_by_verifier": sum(s.get("proposals_rejected", 0) for s in stats),
            "input_tokens": sum(s.get("input_tokens", 0) for s in stats), "output_tokens": sum(s.get("output_tokens", 0) for s in stats)}

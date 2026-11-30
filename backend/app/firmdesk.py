"""The firm's own desk: which cases need a person, how each client is doing, and how the timers stand."""
from statistics import median

from . import autonomy, metrics, sla
from .agent import runner as agent_runner
from .service import manager

PRIORITY = {"high": 0, "medium": 1, "low": 2}


def _why_human(run: dict | None, action: dict, mode: str) -> str:
    if mode == "manual":
        return "Manual mode: a person decides every action."
    if run:
        for s in run["steps"]:
            if s["tool"] == "propose_action" and s["verdict"] == "accepted" and s["output"].get("action_id") == action["id"]:
                au = s["output"].get("autonomy") or {}
                if au.get("blockers"):
                    return "; ".join(au["blockers"])[:300]
    return f"{action['risk'].title()} risk: needs a named approver."


def _cases(conn) -> list[dict]:
    tgt, mode, out = sla.targets(conn), autonomy.get_mode(conn), []
    for row in manager.list_all(conn):
        svc = manager.get(conn, row["id"])
        run = agent_runner.latest_for_service(conn, svc["id"], svc["incident_id"])
        out.append({"svc": svc, "run": run, "timers": sla.compute(svc, svc["events"], tgt), "mode": mode,
                    "touches": metrics.case_touches(conn, svc["incident_id"], bool(svc["waiver"]))})
    return out


def _age(c: dict) -> int:
    return c["timers"]["elapsed_s"]


def queue(conn) -> list[dict]:
    items = []
    for c in _cases(conn):
        svc, run, tm = c["svc"], c["run"], c["timers"]
        reasons, level = [], "low"
        pending = [a for a in svc["actions"] if a["status"] == "pending_approval"]
        blocked = [a for a in svc["actions"] if a["status"] == "blocked"]
        if svc["status"] in ("blocked", "failed", "partially_completed"):
            reasons.append({"code": "service_attention", "text": f"The service is {svc['status'].replace('_', ' ')} and needs an analyst."})
            level = "high"
        if pending:
            reasons.append({"code": "approval", "text": f"{len(pending)} action(s) need a named approver."})
            level = min(level, "medium", key=PRIORITY.get)
        if blocked:
            reasons.append({"code": "gate_blocked", "text": f"{len(blocked)} action(s) were blocked by the policy gate; a person decides whether to override."})
            level = min(level, "medium", key=PRIORITY.get)
        if run and (run["stats"].get("claims_rejected") or run["stats"].get("proposals_rejected")):
            reasons.append({"code": "agent_refused", "text": f"The verifier refused {run['stats'].get('proposals_rejected', 0)} proposal(s) and "
                                                          f"{run['stats'].get('claims_rejected', 0)} claim(s) from the agent."})
        if run and run["mode"] == "rules (fallback)":
            reasons.append({"code": "model_failed", "text": "The model failed and the rule planner finished the case."})
        if svc["status"] == "completed_with_unresolved_risks":
            reasons.append({"code": "unresolved_risks", "text": "Completed with unresolved risks that the report discloses."})
        if tm["state"] in ("at_risk", "breached") and not tm["report_ready"]:
            reasons.append({"code": "sla", "text": f"The report timer is {tm['state'].replace('_', ' ')} ({sla.human(tm['firm_s'])} of {sla.human(tm['target_report_s'])})."})
            level = "high"
        if not reasons:
            continue
        items.append({"service_id": svc["id"], "incident_id": svc["incident_id"], "customer": svc["customer"],
                      "service_name": svc["contract"]["service_name"], "status": svc["status"], "priority": level, "reasons": reasons,
                      "pending_actions": [{"id": a["id"], "template": a["template"], "target": a["target"], "risk": a["risk"],
                                           "why_a_person": _why_human(run, a, c["mode"])} for a in pending],
                      "agent_headline": (run["result"].get("headline") if run else "") or "", "agent_mode": run["mode"] if run else None,
                      "age_s": _age(c), "sla_state": tm["state"]})
    items.sort(key=lambda i: (PRIORITY[i["priority"]], -i["age_s"]))
    return items


def clients(conn) -> list[dict]:
    esc: dict[str, int] = {}
    for i in queue(conn):
        esc[i["customer"].strip().lower()] = esc.get(i["customer"].strip().lower(), 0) + 1
    groups: dict[str, list[dict]] = {}
    for c in _cases(conn):
        groups.setdefault(c["svc"]["customer"].strip().lower(), []).append(c)
    out = []
    for key, cs in groups.items():
        done = [c for c in cs if c["timers"]["report_ready"]]
        firm = [c["timers"]["firm_s"] for c in done]
        n = len(cs)
        out.append({"customer": cs[0]["svc"]["customer"], "cases": n, "open": sum(1 for c in cs if not c["svc"]["status"].startswith(("completed", "failed", "partially"))),
                    "completed": len(done), "waiting_on_customer": sum(1 for c in cs if c["svc"]["status"] == "awaiting_evidence"),
                    "escalations": esc.get(key, 0), "median_firm_time_s": round(median(firm)) if firm else None,
                    "human_touches_per_case": round(sum(c["touches"]["human_touches"] for c in cs) / n, 2),
                    "sla_breached": sum(1 for c in cs if c["timers"]["state"] == "breached"),
                    "last_activity": max(c["svc"]["updated_at"] for c in cs)})
    out.sort(key=lambda r: (-r["escalations"], r["customer"].lower()))
    return out


def sla_summary(conn) -> dict:
    cs = _cases(conn)
    states: dict[str, int] = {}
    for c in cs:
        states[c["timers"]["state"]] = states.get(c["timers"]["state"], 0) + 1
    first = [c["timers"]["first_response_s"] for c in cs if c["timers"]["first_response_s"] is not None]
    rep = [c["timers"]["firm_s"] for c in cs if c["timers"]["report_ready"]]
    return {"targets": sla.targets(conn), "states": states, "cases": len(cs),
            "median_first_response_s": round(median(first)) if first else None, "median_report_s": round(median(rep)) if rep else None,
            "first_response_met": sum(1 for c in cs if c["timers"]["first_response_met"]),
            "first_response_total": sum(1 for c in cs if c["timers"]["first_response_s"] is not None)}


def waivers(conn) -> list[dict]:
    """Every case where the customer chose to continue without requested evidence, with what the firm disclosed as a result."""
    out = []
    for row in manager.list_all(conn):
        svc = manager.get(conn, row["id"])
        w = svc["waiver"]
        if not w:
            continue
        out.append({"service_id": svc["id"], "customer": svc["customer"], "service_name": svc["contract"]["service_name"],
                    "status": svc["status"], "waived_by": w.get("actor", ""), "waived_at": w.get("at", ""), "reason": w.get("reason", ""),
                    "disclosed": [l["text"] for l in svc["limitations"]]})
    out.sort(key=lambda r: (r["customer"].lower(), r["waived_at"]))
    return out

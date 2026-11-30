"""The customer's view of their own cases. Plain words, no internals.

A customer sees: what they asked for, where it stands, what the firm needs from them, how many protective steps were
applied, whether the report is ready, and the limits the firm disclosed. They do not see the audit chain, the agent's
trace, action ids, other customers' cases, or any staff page. Access is by customer name; a case that belongs to
someone else answers 404, the same as a case that does not exist.
"""
from . import intake, sla
from .agent import runner as agent_runner
from .service import manager, report

LABEL = {
    "received": "Received", "accepted": "Accepted", "in_progress": "We are investigating",
    "awaiting_evidence": "We need something from you", "awaiting_approval": "Our team is reviewing the proposed fixes",
    "blocked": "An analyst is looking at this", "completed": "Done",
    "completed_with_unresolved_risks": "Done, with open items", "partially_completed": "Partly done", "failed": "We could not finish",
}
STAGES = [("Received", 1, 1), ("Investigating", 2, 9), ("Fixes reviewed", 10, 11), ("Fixes applied and checked", 12, 13), ("Report ready", 14, 15)]


def _num(tid: str) -> int:
    return int(tid.split("-")[1])


def stages(svc: dict) -> list[dict]:
    tasks = svc["tasks"]
    out, prev_done = [], True
    for name, lo, hi in STAGES:
        rng = [t for t in tasks if lo <= _num(t["id"]) <= hi]
        done = bool(rng) and all(t["status"] in manager.FINISHED for t in rng)
        if done:
            state = "done"
        elif prev_done:
            state = "waiting_on_you" if svc["status"] == "awaiting_evidence" and name == "Investigating" else "active"
        else:
            state = "todo"
        out.append({"name": name, "state": state})
        prev_done = prev_done and done
    return out


def own(conn, service_id: str, customer: str) -> dict:
    svc = manager.get(conn, service_id)
    if svc["customer"].strip().lower() != customer.strip().lower():
        raise manager.ServiceError(f"Service {service_id} not found.", 404)
    return svc


def view(conn, svc: dict) -> dict:
    pause = svc["pause"] or {}
    needs = None
    if svc["status"] == "awaiting_evidence":
        needs = {"kind": "evidence", "message": pause.get("message") or pause.get("reason") or "More evidence is needed to continue.",
                 "items": pause.get("items") or [], "can_continue_without": True}
    acts = [a for a in svc["actions"] if a["status"] not in ("rejected", "blocked")]
    applied = [a for a in acts if a["status"] in ("executed", "verified", "unverified")]
    rep = report.fetch(conn, svc["id"], None)
    run = agent_runner.latest_for_service(conn, svc["id"], svc["incident_id"])
    timers = sla.compute(svc, svc["events"], sla.targets(conn))
    return {"id": svc["id"], "service_name": svc["contract"]["service_name"], "request": svc["request"], "status": svc["status"],
            "status_label": LABEL.get(svc["status"], svc["status"]), "created_at": svc["created_at"], "updated_at": svc["updated_at"],
            "stages": stages(svc), "needs_from_you": needs,
            "protective_steps": {"applied": len(applied), "in_review": len([a for a in acts if a["status"] in ("pending_approval", "approved")]),
                                 "total": len(acts)},
            "headline": (run["result"].get("headline") if run else "") or "",
            "limitations": [l["text"] for l in svc["limitations"]],
            "timing": {"state": timers["state"], "firm_s": timers["firm_s"], "paused": timers["paused"],
                       "customer_wait_s": timers["customer_wait_s"], "target_report_s": timers["target_report_s"],
                       "first_response_s": timers["first_response_s"]},
            "report": {"available": bool(rep), "version": rep["version"] if rep else None,
                       "generated_at": rep["created_at"] if rep else None}}


def list_cases(conn, customer: str) -> list[dict]:
    out = []
    for row in manager.list_all(conn):
        if row["customer"].strip().lower() == customer.strip().lower():
            out.append(view(conn, manager.get(conn, row["id"])))
    return out


def create_case(conn, customer: str, service_type: str, request: str, title: str | None) -> dict:
    svc = manager.create(conn, service_type, customer.strip(), request.strip(), None, title, None, {})
    return view(conn, manager.get(conn, svc["id"]))


def add_evidence(conn, service_id: str, customer: str, files: list[tuple[str, bytes]]) -> dict:
    svc = own(conn, service_id, customer)
    results = [intake.process_upload(conn, svc["incident_id"], name, data) for name, data in files]
    if any(r["outcome"] == "accepted" for r in results) and svc["status"] not in ("completed", "completed_with_unresolved_risks", "failed"):
        manager.advance(conn, service_id)
    return {"results": results, "case": view(conn, manager.get(conn, service_id))}


def continue_without(conn, service_id: str, customer: str, actor: str, reason: str) -> dict:
    own(conn, service_id, customer)
    manager.continue_without(conn, service_id, actor, reason)
    return view(conn, manager.get(conn, service_id))

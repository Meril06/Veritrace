"""The weekly report a managed-security client receives: what came in, what was closed, what the firm changed, what it
could not do, and what it needs from the client. Built only from stored records, in plain words, for one client.

It also lists every limit the firm disclosed (a client waiver, a degraded task, an unverified step), so the client can see
what the firm did not know as well as what it did.
"""
from datetime import datetime, timedelta, timezone
from statistics import median

from . import sla
from .agent import runner as agent_runner
from .service import manager, report

APPLIED = ("executed", "verified", "unverified")
CLOSED = ("completed", "completed_with_unresolved_risks", "partially_completed", "failed")


def _since(days: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def build(conn, customer: str, days: int = 7) -> dict:
    days = max(1, min(int(days), 90))
    since = _since(days)
    tgt = sla.targets(conn)
    rows = [manager.get(conn, r["id"]) for r in manager.list_all(conn)
            if r["customer"].strip().lower() == customer.strip().lower()]
    mine = [s for s in rows if s["created_at"] >= since or s["updated_at"] >= since]
    opened = [s for s in mine if s["created_at"] >= since]
    closed = [s for s in mine if s["status"] in CLOSED]
    done_ok = [s for s in mine if s["status"].startswith("completed")]
    waiting_you = [s for s in mine if s["status"] == "awaiting_evidence"]
    in_review = [s for s in mine if s["status"] == "awaiting_approval"]
    times = []
    cases, limits, steps_applied, steps_review = [], [], 0, 0
    verified_claims = refused = 0
    for s in mine:
        tm = sla.compute(s, s["events"], tgt)
        if tm["report_ready"]:
            times.append(tm["firm_s"])
        acts = [a for a in s["actions"] if a["status"] not in ("rejected", "blocked")]
        applied = [a for a in acts if a["status"] in APPLIED]
        review = [a for a in acts if a["status"] in ("pending_approval", "approved")]
        steps_applied += len(applied)
        steps_review += len(review)
        run = agent_runner.latest_for_service(conn, s["id"], s["incident_id"])
        if run:
            verified_claims += run["stats"].get("claims_verified", 0)
            refused += run["stats"].get("claims_rejected", 0) + run["stats"].get("proposals_rejected", 0)
        for l in s["limitations"]:
            limits.append({"service_id": s["id"], "text": l["text"], "source": l.get("source", "")})
        rep = report.fetch(conn, s["id"], None)
        run_head = (run["result"].get("headline") if run else "") or ""
        if ": " in run_head and run_head.lower().startswith(("rule-based review", "review of")):
            run_head = run_head.split(": ", 1)[1]          # drop the internal "Rule-based review of INC-007:" prefix
        run_head = run_head[:220]
        cases.append({"service_id": s["id"], "service": s["contract"]["service_name"], "status": s["status"],
                      "headline": run_head, "steps_applied": len(applied), "steps_in_review": len(review),
                      "report_ready": bool(rep), "report_after_s": tm["firm_s"] if tm["report_ready"] else None,
                      "waived": bool(s["waiver"]), "created_at": s["created_at"]})
    needs = [{"service_id": s["id"], "ask": (s["pause"] or {}).get("message") or (s["pause"] or {}).get("reason")
              or "More evidence is needed to continue."} for s in waiting_you]
    return {"customer": customer, "days": days, "since": since,
            "totals": {"opened": len(opened), "closed": len(closed), "closed_cleanly": len(done_ok),
                       "waiting_on_you": len(waiting_you), "fixes_in_review": len(in_review),
                       "protective_steps_applied": steps_applied, "protective_steps_in_review": steps_review,
                       "median_report_s": round(median(times)) if times else None,
                       "claims_verified": verified_claims, "agent_claims_or_proposals_refused": refused},
            "needs_from_you": needs, "limits": limits, "cases": cases,
            "note": "Built from this workspace's records. Times are measured from when the request arrived to when the report was ready."}

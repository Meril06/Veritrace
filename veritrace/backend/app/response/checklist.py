"""Incident response checklist.

A checklist of what a responder should do for this case. Automated rows track VERITRACE's own sandbox
actions. Manual rows are steps VERITRACE does NOT perform; they are listed so nothing is assumed done.
Rows come from fixed rules over the recorded findings, not from free text.
"""
from ..reasoning.context import load_ctx
from . import engine
from .templates import SAFETY

STATUS_LABEL = {
    "pending_approval": "Waiting for approval", "blocked": "Blocked by policy", "approved": "Approved, not run",
    "rejected": "Rejected", "executed": "Run in sandbox, not verified", "verified": "Verified",
    "partly_verified": "Partially verified", "verification_failed": "Verification failed",
    "unverified": "Unverified", "verification_blocked": "Verification blocked",
    "rolled_back": "Rolled back",
}


def build(conn, incident_id: str) -> dict:
    ctx = load_ctx(conn, incident_id)
    rules = {f["rule_id"] for f in ctx.findings}
    rows: list[dict] = []

    def manual(step: str, why: str, refs: list[str]):
        rows.append({"id": f"CL-{len(rows) + 1:02d}", "kind": "manual", "step": step, "why": why,
                     "status": "To do outside VERITRACE", "references": refs})

    fid = lambda *rs: [f["id"] for f in ctx.findings if f["rule_id"] in rs]  # noqa: E731
    manual("Keep the original email and headers in the case file.", "The stored copy is read-only; the mail "
           "system copy is the original.", [e["id"] for e in ctx.evidence if e["source_type"] == "email"])
    if rules & {"R-EMAIL-001", "R-EMAIL-003", "R-IOC-001", "R-URL-001"}:
        manual("Search every mailbox for other copies of this message.", "A campaign usually reaches several "
               "recipients. VERITRACE sees only the evidence supplied.", fid("R-EMAIL-001", "R-EMAIL-003", "R-IOC-001"))
        manual("Ask the recipient whether they opened the link or the attachment.", "The evidence does not show "
               "user actions, only what was recorded.", fid("R-EMAIL-002", "R-URL-001"))
    if rules & {"R-EMAIL-002", "R-END-001"}:
        manual("Check the endpoint for the attachment: file creation, execution and persistence.", "A process "
               "event was recorded but VERITRACE cannot inspect the device.", fid("R-EMAIL-002", "R-END-001"))
    if rules & {"R-NET-001", "R-NET-003"}:
        manual("Review firewall and proxy logs for the listed destination beyond the supplied window.",
               "Only the supplied time window is known.", fid("R-NET-001", "R-NET-003"))
    manual("If any sign-in or credential entry happened, reset credentials and review sessions.",
           "No sign-in records were supplied. VERITRACE never resets a real account.", fid("R-URL-001"))
    for a in engine.list_actions(conn, incident_id):
        rows.append({"id": f"CL-{len(rows) + 1:02d}", "kind": "automated",
                     "step": f"{a['template_name']}: {a['target']}",
                     "why": a["details"]["expected_outcome"] + " Sandbox only.",
                     "status": STATUS_LABEL.get(a["status"], a["status"]), "references": [a["id"]]})
    done = sum(1 for r in rows if r["kind"] == "automated" and r["status"] == "Verified")
    return {"items": rows, "safety": SAFETY,
            "summary": f"{sum(1 for r in rows if r['kind'] == 'automated')} sandbox action(s), {done} verified; "
                       f"{sum(1 for r in rows if r['kind'] == 'manual')} manual step(s) not performed by VERITRACE."}

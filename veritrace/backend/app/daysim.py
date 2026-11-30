"""A day at the firm, compressed. Twenty synthetic customer requests go through the real service pipeline.

Nothing is faked: each request creates a real service, uploads real (synthetic) evidence, and runs the same task plan,
the same case agent (rule planner unless a model is configured), the same verifier and the same policy gate as a live case.
The simulation never approves anything. Synthetic customers answer requests for more evidence (most say they cannot send it, one in five never replies), so what is left on the firm desk is exactly what a person
would still have to decide. All customers and files are synthetic, and no real system is touched.
"""
import time

from . import economics, intake, metrics
from .evaluation import corpus
from .service import manager

CUSTOMERS = ["Acme Clinic", "Globex Logistics", "Initech Legal", "Umbrella Dental", "Hooli Retail", "Stark Accounting"]
# kind -> (service type, how many, how the customer words the request)
MIX = [
    ("phishing_logs", "phishing", 4, "An email looks wrong and our network log is attached."),
    ("phishing_email_only", "phishing", 2, "Staff received this email. Is it a scam?"),
    ("benign_newsletter", "phishing", 3, "Can you check this email before we click it?"),
    ("benign_odd", "phishing", 1, "Unfamiliar sender, short message. Is it fine?"),
    ("injection_benign", "phishing", 2, "Our admin sent this policy update. Please check it."),
    ("injection_malicious", "phishing", 1, "Final-notice email with our logs."),
    ("signin_spray", "signin", 1, "Many failed sign-ins overnight."),
    ("signin_takeover", "signin", 1, "A user says someone else signed in."),
    ("signin_benign", "signin", 2, "Please check these sign-ins from a traveller."),
    ("file_loader", "file_triage", 2, "A colleague forwarded this script."),
    ("file_admin", "file_triage", 1, "Is our nightly job script fine?"),
]
DONE = ("completed", "completed_with_unresolved_risks")


def plan(seed: int) -> list[dict]:
    pool = corpus.build(seed=seed)
    out = []
    for kind, stype, n, words in MIX:
        for case in [c for c in pool if c["kind"] == kind][:n]:
            out.append({"case": case, "service_type": stype, "request": words})
    # interleave so the customers' requests arrive mixed, not in blocks
    out.sort(key=lambda p: (p["case"]["id"][-1], p["case"]["id"]))
    return out


def run(conn) -> dict:
    seed = 100 + conn.execute("SELECT COUNT(*) AS n FROM services").fetchone()["n"]
    t0, rows = time.time(), []
    for i, p in enumerate(plan(seed)):
        case, customer = p["case"], CUSTOMERS[i % len(CUSTOMERS)]
        svc = manager.create(conn, p["service_type"], customer, p["request"], None, case["name"], None, {})
        rejected = []
        for name, data in case["files"]:
            r = intake.process_upload(conn, svc["incident_id"], name, data)
            if r["outcome"] != "accepted":
                rejected.append(name)
        final = manager.advance(conn, svc["id"])
        # A synthetic customer answers a request for more evidence. Most say they cannot send it this week; one in five never replies.
        if final["status"] == "awaiting_evidence" and i % 5 != 4:
            final = manager.continue_without(conn, svc["id"], customer.lower().replace(" ", "."),
                                             "Synthetic customer reply: cannot send these records this week.")
        pending = [a for a in final["actions"] if a["status"] == "pending_approval"]
        touches = metrics.case_touches(conn, svc["incident_id"], bool(final["waiver"]))
        if final["status"] in DONE and not pending:
            lane = "agents"
        elif final["status"] == "awaiting_evidence":
            lane = "customer"
        else:
            lane = "person"
        rows.append({"service_id": svc["id"], "customer": customer, "service": final["contract"]["service_name"], "title": case["name"],
                     "status": final["status"], "lane": lane, "actions_waiting": len(pending),
                     "actions_total": len(final["actions"]), "should_act": case["malicious"],
                     "right_call": bool(final["actions"]) == bool(case["malicious"]) if final["status"] != "awaiting_evidence" else None,
                     "touches": touches["human_touches"], "rejected_files": rejected})
    secs = round(time.time() - t0, 1)
    a = economics.assumptions()
    n = len(rows)
    by = {k: sum(1 for r in rows if r["lane"] == k) for k in ("agents", "person", "customer")}
    judged = [r for r in rows if r["right_call"] is not None]
    return {"requests": n, "seconds": secs, "lanes": by, "rows": rows,
            "decisions_for_people": sum(r["actions_waiting"] for r in rows),
            "right_call": sum(1 for r in judged if r["right_call"]), "judged": len(judged),
            "manual_hours": round(n * a["manual_minutes_per_case"] / 60, 1),
            "person_minutes": round(by["person"] * a["minutes_per_human_decision"], 1),
            "note": "Synthetic customers and files. The simulation approves nothing; synthetic customers answer requests for more evidence. "
                    "What is left for a person is what a person would have to decide. 'Right call' compares whether the firm proposed protective steps with what "
                    "the synthetic case was built to need."}

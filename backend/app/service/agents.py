"""Agent view: the service plan presented as eight named workflow stages.

These are backend modules run by one state machine, not eight models. Everything shown is read from the
stored task, event and action records, so nothing here is invented. A stage that did not run says so.
"""
AGENTS = [
    ("intake", "Intake Agent", "Checks the submitted evidence and records its integrity.", ["T-01"]),
    ("intelligence", "Intelligence Agent", "Parses URLs offline and compares indicators with the local synthetic list. No live feed is queried.", ["T-03"]),
    ("investigation", "Investigation Agent", "Analyzes the email, file metadata and logs.", ["T-02", "T-04", "T-05"]),
    ("correlation", "Correlation Agent", "Links records across evidence by fixed rules.", ["T-06"]),
    ("risk", "Risk Agent", "Scores five hypotheses and lists missing evidence; the risk score is computed from these.", ["T-07", "T-08"]),
    ("response", "Response Agent", "Plans fixed-template actions, collects approval, executes in the sandbox and verifies.", ["T-10", "T-11", "T-12", "T-13"]),
    ("reporting", "Reporting Agent", "Produces the customer report (HTML, PDF, JSON).", ["T-15"]),
    ("supervisor", "Supervisor Agent", "Independent quality review and the completion assessment against the contract.", ["T-09", "T-14"]),
]
SIGNIN_ROLES = {
    "intelligence": "Compares source addresses with the local synthetic indicator list. No live feed is queried.",
    "investigation": "Reads the sign-in log: failures, MFA prompts, countries, devices and timing.",
    "risk": "Scores five explanations (takeover, legitimate, failed attempts, privileged account, not enough evidence) and lists missing evidence.",
}
FINAL = {"completed", "degraded", "not_applicable", "failed", "deferred", "skipped"}


def _summary(output: dict) -> str:
    parts = []
    for k, v in (output or {}).items():
        if isinstance(v, (int, float, str)) and not isinstance(v, bool) and len(str(v)) <= 60:
            parts.append(f"{k.replace('_', ' ')}: {v}")
        elif isinstance(v, (list, dict)):
            parts.append(f"{k.replace('_', ' ')}: {len(v)}")
        if len(parts) == 4:
            break
    return "; ".join(parts)


def _status(tasks: list[dict], paused_on: str | None) -> str:
    st = [t["status"] for t in tasks]
    if any(s == "failed" for s in st):
        return "Failed"
    if any(s == "running" for s in st):
        return "Running"
    if paused_on and any(t["id"] == paused_on for t in tasks):
        return "Waiting for a person"
    if all(s == "pending" for s in st):
        return "Not started"
    if any(s == "pending" for s in st):
        return "In progress"
    if all(s in ("deferred", "skipped") for s in st):
        return "Skipped"
    if any(s == "degraded" for s in st):
        return "Completed with fallback"
    if all(s == "not_applicable" for s in st):
        return "Not needed for this case"
    return "Completed"


def supervisor_checks(svc: dict) -> list[dict]:
    tasks = {t["id"]: t for t in svc["tasks"]}
    done = svc["status"] in ("completed", "completed_with_unresolved_risks", "partially_completed", "failed")
    problems = [t["id"] for t in tasks.values() if t["status"] in ("degraded", "failed")]
    unfinished = [t["id"] for t in tasks.values() if t["status"] not in FINAL]
    out = []
    out.append({"check": "Every planned task reached a final status", "applies": done,
                "passed": not unfinished, "detail": f"Unfinished: {', '.join(unfinished)}" if unfinished else "All tasks are final."})
    out.append({"check": "Failures and fallbacks are disclosed", "applies": bool(problems),
                "passed": bool(svc.get("limitations")) or not problems,
                "detail": f"{len(svc.get('limitations', []))} limitation(s) recorded for {', '.join(problems) or 'no task'}."})
    ran_unapproved = [a["id"] for a in svc.get("actions", []) if a.get("execution") and not a.get("approval")]
    out.append({"check": "No action ran without approval", "applies": True, "passed": not ran_unapproved,
                "detail": f"Run without approval: {', '.join(ran_unapproved)}" if ran_unapproved else "Every executed action has an approval record."})
    bad_verif = [a["id"] for a in svc.get("actions", []) if a.get("verification") and a["verification"]["outcome"] in ("Failed",)]
    out.append({"check": "Status does not overstate verification", "applies": done,
                "passed": not (bad_verif and svc["status"] == "completed"),
                "detail": f"Failed verification on {', '.join(bad_verif)}; final status is {svc['status']}." if bad_verif else "No failed verification."})
    out.append({"check": "A fully completed status has no failed or fallback task", "applies": svc["status"] == "completed",
                "passed": not problems, "detail": f"Affected tasks: {', '.join(problems)}" if problems else "None."})
    t09 = tasks.get("T-09")
    out.append({"check": "Quality gate decided before any action was planned", "applies": bool(t09) and tasks["T-10"]["status"] != "pending",
                "passed": bool(t09) and t09["status"] in ("completed", "degraded"),
                "detail": f"T-09 is {t09['status']}." if t09 else "No quality review task."})
    for c in out:
        c["result"] = "not applicable yet" if not c["applies"] else ("pass" if c["passed"] else "FAIL")
    return out


def build(svc: dict) -> dict:
    tasks = {t["id"]: t for t in svc["tasks"]}
    paused_on = (svc.get("pause") or {}).get("task_id")
    out = []
    for aid, name, role, ids in AGENTS:
        ts = [tasks[i] for i in ids if i in tasks]
        if not ts:
            continue
        evs = [e for e in svc["events"] if e.get("task_id") in ids]
        out.append({
            "id": aid, "name": name, "role": SIGNIN_ROLES.get(aid, role) if svc.get("service_type") == "signin" else role, "status": _status(ts, paused_on),
            "tasks": [{"id": t["id"], "name": t["name"], "status": t["status"], "attempts": t["attempt"],
                       "max_attempts": t["max_attempts"], "component": t["component"], "fallback": t["fallback"],
                       "error": t.get("error"), "started_at": t.get("started_at"), "finished_at": t.get("finished_at"),
                       "summary": _summary(t["output"])} for t in ts],
            "unavailable": [f"{t['id']} {t['name']}: {t['status'].replace('_', ' ')}" + (f" ({t['error']})" if t.get("error") else "")
                            for t in ts if t["status"] in ("failed", "degraded", "deferred", "skipped", "not_applicable")],
            "log": [{"seq": e["seq"], "ts": e["ts"], "event": e["event"], "task_id": e["task_id"],
                     "detail": e["detail"]} for e in evs],
        })
    checks = supervisor_checks(svc)
    for a in out:
        if a["id"] == "supervisor":
            a["validations"] = checks
            if any(c["result"] == "FAIL" for c in checks):
                a["status"] = "Failed validation"
    return {"service_id": svc["id"], "status": svc["status"], "agents": out,
            "note": "These stages are backend modules driven by one state machine, which calls no model itself. The Response Agent stage plans through the case agent (see the Case agent tab). "
                    "All content here is read from the stored task, event and action records."}

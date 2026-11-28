"""Completion Engine: decides what state a service is really in.

A report existing never completes a service. Nine dimensions are checked against the stored records, and
the status follows from them:

  completed                        every dimension passes and nothing is left open
  completed_with_unresolved_risks  deliverable is sound, but disclosed limitations or open risks remain
  partially_completed              a required task failed or ran degraded, a verification failed, or no report
  blocked                          the service cannot be released until a person acts
  failed                           the evidence cannot support the service at all
"""
import json

from ..qa import gate
from ..reasoning import engine as reasoning
from ..response import engine as response

DONE = {"completed", "degraded", "not_applicable", "deferred"}


def _dim(name, result, detail):
    return {"dimension": name, "result": result, "detail": detail}


def assess(conn, svc: dict, tasks: list[dict], final: bool = False) -> dict:
    iid = svc["incident_id"]
    by = {t["id"]: t for t in tasks}
    pre = [t for t in tasks if t["id"] < "T-14"]
    dims: list[dict] = []
    reasons: list[str] = []
    risks: list[str] = []

    # 1 required tasks
    failed = [t for t in pre if t["status"] in ("failed", "skipped")]
    pending = [t for t in pre if t["status"] in ("pending", "running")]
    degraded = [t for t in pre if t["status"] == "degraded"]
    dims.append(_dim("Required tasks", "fail" if failed or pending else "attention" if degraded else "pass",
                     f"{len(pre) - len(failed) - len(pending)} of {len(pre)} finished"
                     + (f"; failed or skipped: {', '.join(t['id'] for t in failed)}" if failed else "")
                     + (f"; still pending: {', '.join(t['id'] for t in pending)}" if pending else "")
                     + (f"; degraded: {', '.join(t['id'] for t in degraded)}" if degraded else "") + "."))
    reasons += [f"{t['id']} {t['name']} ended {t['status']}." for t in failed + degraded]

    # 2 required deliverables
    run = reasoning.latest(conn, iid)
    have = {"Findings": conn.execute("SELECT 1 FROM findings WHERE incident_id = ?", (iid,)).fetchone() is not None,
            "Hypothesis evaluation": bool(run), "Evidence gaps": bool(run),
            "Quality review": by["T-09"]["status"] == "completed",
            "Remediation plan": by["T-10"]["status"] in DONE}
    missing = [k for k, v in have.items() if not v]
    dims.append(_dim("Required deliverables", "fail" if missing else "pass",
                     "All present." if not missing else "Missing: " + ", ".join(missing) + "."))

    # 3 evidence analysis
    ev = [dict(r) for r in conn.execute("SELECT id, integrity_status FROM evidence WHERE incident_id = ?", (iid,))]
    runs = conn.execute("SELECT status FROM analysis_runs WHERE incident_id = ?", (iid,)).fetchall()
    badev = [e["id"] for e in ev if e["integrity_status"] in ("tampered", "missing")]
    anyfail = any(r["status"] == "failed" for r in runs)
    dims.append(_dim("Evidence analysis", "fail" if not runs else "attention" if badev or anyfail else "pass",
                     f"{len(ev)} evidence file(s), {len(runs)} analyzer run(s)"
                     + (f"; integrity failed: {', '.join(badev)}" if badev else "")
                     + ("; at least one analyzer run failed" if anyfail else "") + "."))

    # 4 QA
    qa = gate.latest(conn, iid)
    latest = qa.get("latest") if qa else None
    ready = bool(latest) and latest["verdict"] == "Report ready" and not qa.get("stale")
    dims.append(_dim("Quality review", "pass" if ready else "fail",
                     f"Review {latest['run']}: {latest['verdict']}." + (" It is out of date." if qa.get("stale") else "")
                     if latest else "No quality review has run."))

    # 5 limitation disclosure
    lim = svc["limitations"]
    acts = response.list_actions(conn, iid)
    unshown = [a for a in acts if a["status"] in ("unverified", "partly_verified", "verification_failed", "verification_blocked")]
    undisclosed = []
    if (degraded or failed) and not lim:
        undisclosed.append("task problems")
    for a in unshown:
        if not any(a["id"] in l["text"] for l in lim):
            undisclosed.append(a["id"])
    dims.append(_dim("Limitation disclosure", "fail" if undisclosed else "pass",
                     f"{len(lim)} limitation(s) recorded; each degraded task and unverified action is covered."
                     if not undisclosed else "Not disclosed: " + ", ".join(undisclosed) + "."))

    # 6 approval
    waiting = [a for a in acts if a["status"] == "pending_approval"]
    self_approved = [a["id"] for a in acts if a["approval"] and not a["approval"].get("rejected")
                     and a["approval"]["approver"].strip().lower() == a["proposed_by"].strip().lower()]
    dims.append(_dim("Approval", "fail" if waiting or self_approved else "pass",
                     (f"Waiting for a decision: {', '.join(a['id'] for a in waiting)}. " if waiting else "")
                     + (f"Approved by the proposer: {', '.join(self_approved)}. " if self_approved else "")
                     or f"{sum(1 for a in acts if a['approval'])} decision(s) recorded; none by the proposer."))

    # 7 execution
    stuck = [a for a in acts if a["status"] == "approved"]
    dims.append(_dim("Execution", "fail" if stuck else "pass",
                     f"Approved but not run: {', '.join(a['id'] for a in stuck)}." if stuck else
                     f"{sum(1 for a in acts if a['execution'])} action(s) run in the sandbox."))

    # 8 verification
    ran = [a for a in acts if a["execution"]]
    notver = [a for a in ran if a["status"] in ("executed", "verification_failed", "verification_blocked")]
    soft = [a for a in ran if a["status"] in ("unverified", "partly_verified")]
    dims.append(_dim("Verification", "fail" if notver else "attention" if soft else "pass",
                     "No action was executed." if not ran else
                     f"{sum(1 for a in ran if a['status'] == 'verified')} of {len(ran)} verified"
                     + (f"; not shown to work: {', '.join(a['id'] for a in notver)}" if notver else "")
                     + (f"; effect only partly or not shown: {', '.join(a['id'] for a in soft)}" if soft else "") + "."))
    reasons += [f"{a['id']} {a['template_name']} {a['target']}: {a['verification']['outcome'] if a['verification'] else 'not verified'}. "
                "Its effect is not shown, so it is not reported as done." for a in notver]

    # 9 report
    rep = conn.execute("SELECT version, digest FROM service_reports WHERE service_id = ? ORDER BY version DESC LIMIT 1",
                       (svc["id"],)).fetchone()
    if not final:
        dims.append(_dim("Report", "not_assessed", "Assessed after the report is generated."))
    else:
        dims.append(_dim("Report", "pass" if rep else "fail",
                         f"Report version {rep['version']} stored (digest {rep['digest'][:12]})." if rep else
                         "No report was delivered."))
        if not rep:
            reasons.append("The report was not delivered.")

    # unresolved risks (things the customer must still deal with, apart from process problems)
    risks += [f"{a['id']} {a['template_name']} {a['target']} is {a['status'].replace('_', ' ')}." for a in unshown if a not in notver]
    risks += [f"{a['id']} {a['template_name']} {a['target']} was {a['status'].replace('_', ' ')}: the risk it addressed "
              "is not closed." for a in acts if a["status"] in ("rejected", "blocked")]
    if svc["waiver"]:
        risks.append("Evidence requested from the customer was not supplied: " + svc["waiver"]["reason"])
    if run:
        unc = [c for c in run["payload"]["contradictions"] if c["kind"] == "unconfirmed"]
        risks += [f"Unconfirmed: {c['claim']}." for c in unc]
    risks = list(dict.fromkeys(risks))

    # status
    if by["T-01"]["status"] == "failed":
        status = "failed"
        reasons.insert(0, "Evidence failed validation entirely, so no analysis was possible.")
    elif not ready and not failed:
        status = "blocked"
        reasons.insert(0, "Quality review does not allow the findings to be released.")
    elif failed or degraded or notver or (final and not rep):
        status = "partially_completed"
    elif lim or risks or soft:
        status = "completed_with_unresolved_risks"
        reasons += [l["text"] for l in lim if l["text"] not in reasons]
        reasons += [r for r in risks if r not in reasons]
    else:
        status = "completed"
        reasons.append("Every dimension passed and nothing is left open.")
    return {"status": status, "dimensions": dims, "reasons": list(dict.fromkeys(reasons)),
            "unresolved_risks": risks, "limitations": lim, "final": final}

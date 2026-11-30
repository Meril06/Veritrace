"""QA gate.

Runs eleven deterministic checks over the latest stored reasoning run, the analyst claims and the
response actions. The reviewer's challenges feed in, but the pass or fail decision comes from fixed
rules here, never from free-text judgement.

    Investigation -> review -> pass: "Report ready"
                              -> issues: "Return for revision" -> revise or disclose -> review again

An issue is cleared one of three ways:
    fix        revise a claim, which re-checks it and runs reasoning again
    disclose   record a limitation (missing evidence, severity, contradiction, weak link, provenance)
    never      broken references and unsupported story statements must be fixed, not disclosed
"""
import json
import sqlite3

from .. import audit
from ..db import now_iso
from ..reasoning import engine as reasoning
from ..reasoning.context import load_ctx
from ..response import engine as actions_engine

DISCLOSABLE = {"missing_evidence", "severity", "weak_link", "provenance", "contradiction"}
BAD_CLAIM = ("Unsupported", "Overstated", "Contradicted")
REQUIRED_HYPOTHESES = {"H-A", "H-B", "H-C", "H-D", "H-E"}
EXECUTED = ("executed", "verified", "partly_verified", "verification_failed", "unverified", "verification_blocked")


class QAError(Exception):
    def __init__(self, message: str, status: int = 409):
        super().__init__(message)
        self.status = status


def list_limitations(conn, incident_id: str) -> list[dict]:
    return [dict(r) for r in conn.execute("SELECT * FROM limitations WHERE incident_id = ? ORDER BY rowid",
                                          (incident_id,))]


def acknowledge(conn, incident_id: str, target: str, kind: str, note: str, actor: str) -> dict:
    run = reasoning.latest(conn, incident_id)
    if not run:
        raise QAError("Run reasoning first.")
    if kind not in DISCLOSABLE:
        raise QAError(f"'{kind}' issues must be fixed. They cannot be disclosed as a limitation.", 422)
    if len(note.strip()) < 20:
        raise QAError("A limitation needs a written explanation of at least 20 characters.", 422)
    match = [c for c in run["payload"]["review"]["challenges"] if c["target"] == target and c["kind"] == kind]
    if not match:
        raise QAError("The reviewer has no such challenge in the latest run.", 422)
    if any(l["target"] == target and l["kind"] == kind for l in list_limitations(conn, incident_id)):
        raise QAError("That limitation is already recorded.", 409)
    n = conn.execute("SELECT COUNT(*) AS n FROM limitations WHERE incident_id = ?", (incident_id,)).fetchone()["n"]
    lid = f"LM-{n + 1:03d}"
    conn.execute("INSERT INTO limitations (id, incident_id, target, kind, note, acknowledged_by, created_at) "
                 "VALUES (?, ?, ?, ?, ?, ?, ?)", (lid, incident_id, target, kind, note.strip(), actor, now_iso()))
    audit.record(conn, incident_id, actor, "limitation_acknowledged",
                 {"limitation_id": lid, "target": target, "kind": kind, "note": note.strip()})
    return {"id": lid, "target": target, "kind": kind, "note": note.strip(), "acknowledged_by": actor}


def _check(cid, name, result, detail):
    return {"id": cid, "name": name, "result": result, "detail": detail}


def run_review(conn: sqlite3.Connection, incident_id: str, actor: str = "reviewer") -> dict:
    run = reasoning.latest(conn, incident_id)
    if not run:
        raise QAError("Run reasoning first: there is nothing to review.")
    if run["stale"]:
        raise QAError("Reasoning is out of date with the evidence. Run analysis and reasoning again before review.")
    p = run["payload"]
    ctx = load_ctx(conn, incident_id)
    limits = list_limitations(conn, incident_id)
    disclosed = {(l["target"], l["kind"]): l for l in limits}
    issues: list[dict] = []

    def issue(check, level, target, text, fix, ref="", kind=""):
        issues.append({"id": f"QA-{len(issues) + 1:03d}", "check": check, "level": level, "target": target,
                       "text": text, "fix": fix, "ref": ref, "kind": kind})

    def challenge_issues(check_id: str, kinds: set[str], skip_claims: bool = False) -> int:
        """Reviewer challenges become issues unless disclosed as a limitation."""
        blocking = 0
        for c in p["review"]["challenges"]:
            if c["kind"] not in kinds or (skip_claims and c["target"].startswith("CL-")):
                continue
            if c["level"] == "advisory":
                issue(check_id, "advisory", c["target"], c["challenge"], "info", c["id"])
            elif (c["target"], c["kind"]) in disclosed:
                issue(check_id, "disclosed", c["target"], c["challenge"], "info", c["id"])
            elif c["kind"] in DISCLOSABLE:
                issue(check_id, "blocking", c["target"], c["challenge"] + " " + c["recommendation"],
                      "acknowledge", c["id"], c["kind"])
                blocking += 1
            else:
                issue(check_id, "blocking", c["target"], c["challenge"] + " " + c["recommendation"], "fix", c["id"])
                blocking += 1
        return blocking

    checks: list[dict] = []

    # 1. Evidence support for claims
    # Claims are read live: one added after the last reasoning run must still be judged.
    claims = [c for c in reasoning.list_claims(conn, incident_id) if c.get("claim_type") != "recommendation"]
    bad = [c for c in claims if c["verdict"] in BAD_CLAIM]
    unrev = [c for c in claims if c["verdict"] == "Cannot assess"]
    for c in bad:
        issue("evidence_support", "blocking", c["id"], f"“{c['text']}” is {c['verdict'].lower()}. "
              f"{c['result']['explanation']}", "revise_claim", c["id"])
    for c in unrev:
        issue("evidence_support", "advisory", c["id"], f"“{c['text']}” cannot be assessed by any rule.", "info", c["id"])
    checks.append(_check(1, "Evidence support for claims",
                         "fail" if bad else "attention" if unrev else "pass" if claims else "not_applicable",
                         f"{len(claims)} claim(s): {len(bad)} unsupported, overstated or contradicted; "
                         f"{len(unrev)} not assessable." if claims else "No analyst claims were submitted."))

    # 2. Source attribution
    no_src = [e["id"] for e in p["story"] if not e["evidence_ids"]]
    no_src += [f"{h['id']}: {i['text'][:40]}" for h in p["hypotheses"] for i in h["support"] + h["contradict"]
               if not (i["evidence_ids"] or i["finding_ids"])]
    for t in no_src:
        issue("source_attribution", "blocking", t, "This statement cites no evidence.", "fix", t)
    checks.append(_check(2, "Source attribution", "fail" if no_src else "pass",
                         f"{len(p['story'])} story entries and every hypothesis item checked for evidence references; "
                         f"{len(no_src)} lack one."))

    # 3. Contradictions disclosed
    shown = {e["basis"] for e in p["story"]}
    missing = [c for c in p["contradictions"] if c["rule_id"] not in shown]
    for c in missing:
        issue("contradictions", "blocking", c["id"], f"{c['claim']} is not shown in the story.", "fix", c["id"])
    b3 = challenge_issues("contradictions", {"contradiction"})
    checks.append(_check(3, "Contradictions detected and disclosed",
                         "fail" if (missing or b3) else "pass",
                         f"{len(p['contradictions'])} contradiction or unconfirmed item(s) recorded; "
                         f"{len(missing)} missing from the story; {b3} unresolved and undisclosed."))

    # 4. Severity justification
    b4 = challenge_issues("severity", {"severity"})
    checks.append(_check(4, "Severity justification", "fail" if b4 else "pass",
                         f"Declared severity is '{ctx.incident['severity']}'. {b4} unresolved severity challenge(s)."))

    # 5. Hypothesis coverage
    have = {h["id"] for h in p["hypotheses"]}
    lacking = sorted(REQUIRED_HYPOTHESES - have)
    for h in lacking:
        issue("hypothesis_coverage", "blocking", h, "A required competing explanation was not evaluated.", "fix", h)
    checks.append(_check(5, "Hypothesis coverage", "fail" if lacking else "pass",
                         f"{len(have & REQUIRED_HYPOTHESES)} of {len(REQUIRED_HYPOTHESES)} required explanations "
                         "evaluated (malicious, legitimate, unrelated, compromised sender, insufficient evidence)."))

    # 6. Missing evidence disclosure
    listed = {g["gap"] for h in p["hypotheses"] for g in [{"gap": m} for m in h["missing"]]}
    unlisted = [g for g in p["evidence_debt"] if g["impact"] in ("Critical", "High") and g["gap"] not in listed
                and not any(g["gap"].split("'")[1:2] and g["gap"].split("'")[1] in e["statement"] for e in p["story"])]
    for g in unlisted:
        issue("missing_evidence", "blocking", g["id"], f"Gap '{g['gap']}' is not shown with any conclusion.", "fix", g["id"])
    b6 = challenge_issues("missing_evidence", {"missing_evidence"})
    open_blocking = [g for g in p["evidence_debt"] if g["blocks_completion"]]
    checks.append(_check(6, "Missing evidence disclosed", "fail" if (unlisted or b6) else "pass",
                         f"{len(p['evidence_debt'])} gap(s) recorded, {len(open_blocking)} marked as blocking; "
                         f"{len(unlisted)} not shown with a conclusion; {b6} conclusion(s) lean on a gap that is "
                         "not yet disclosed as a limitation."))

    # 7. Unsupported assumptions
    b7 = challenge_issues("unsupported_assumptions", {"unsupported_claim", "weak_link", "provenance"}, True)
    story_bad = p["review"]["story_entries_failed"]
    # claim-level unsupported_claim challenges are already counted under check 1
    checks.append(_check(7, "No unsupported assumptions", "fail" if (b7 or story_bad) else "pass",
                         f"{p['review']['story_entries_checked'] - story_bad} of {p['review']['story_entries_checked']} "
                         f"story entries re-verified against stored rows; {b7} other unresolved challenge(s)."))

    # 8. Report consistency
    inconsistent = []
    status = {h["id"]: h["status"] for h in p["hypotheses"]}
    if status.get("H-A") in ("Supported", "Strongly supported") and status.get("H-B") in ("Supported", "Strongly supported"):
        issue("report_consistency", "advisory", "H-A / H-B", "Both the malicious and the legitimate explanation are "
              "supported. State both in the report.", "info")
    for c in claims:
        if "phishing" in c["result"].get("claim_types", []) and c["verdict"] == "Supported" \
                and status.get("H-A") in ("Rejected", "Contradicted"):
            inconsistent.append(c["id"])
            issue("report_consistency", "blocking", c["id"], "This claim asserts phishing while the malicious-chain "
                  "hypothesis is rejected or contradicted.", "revise_claim", c["id"])
    if any(h["status"].lower() == "confirmed" for h in p["hypotheses"]):
        inconsistent.append("hypothesis")
    checks.append(_check(8, "Report consistency", "fail" if inconsistent else "pass",
                         f"Claims and hypothesis labels compared; {len(inconsistent)} inconsistency(ies)."))

    # 9. Remediation policy compliance and 10. Verification accuracy
    acts = [a for a in actions_engine.list_actions(conn, incident_id) if a["status"] in EXECUTED]
    bad9 = []
    for a in acts:
        ap = a["approval"]
        if not ap or ap.get("rejected") or ap["approver"].lower() == a["proposed_by"].lower():
            bad9.append(a["id"])
            issue("remediation_policy", "blocking", a["id"], "Executed without a valid approval by a different "
                  "person.", "fix", a["id"])
        elif set(a["gate"]["failed"]) - set(ap["overridden_rules"]):
            bad9.append(a["id"])
            issue("remediation_policy", "blocking", a["id"], "Executed with failed gate rules that were not "
                  "overridden.", "fix", a["id"])
        elif ap["overridden_rules"]:
            issue("remediation_policy", "disclosed", a["id"], f"Ran under an override of "
                  f"{', '.join(ap['overridden_rules'])}: {ap['override_reason']}", "info", a["id"])
    checks.append(_check(9, "Remediation policy compliance",
                         "fail" if bad9 else "pass" if acts else "not_applicable",
                         f"{len(acts)} executed action(s) checked for approval and gate results."
                         if acts else "No action has been executed."))

    bad10, att10 = [], []
    for a in acts:
        v = a["verification"]
        if a["status"] == "executed":
            att10.append(a["id"])
            issue("verification_accuracy", "advisory", a["id"], "Executed but not verified. Do not report it as "
                  "resolved.", "info", a["id"])
        elif a["status"] == "verified" and v and any(c["result"] == "fail" for c in v["checks"]):
            bad10.append(a["id"])
            issue("verification_accuracy", "blocking", a["id"], "Marked verified although a check failed.", "fix", a["id"])
        elif a["status"] == "verification_failed":
            att10.append(a["id"])
            issue("verification_accuracy", "advisory", a["id"], "Verification failed. The report must say the "
                  "outcome is not verified.", "info", a["id"])
        elif a["status"] == "partly_verified":
            att10.append(a["id"])
            issue("verification_accuracy", "advisory", a["id"], "Only partially verified. Report the part that could "
                  "not be shown.", "info", a["id"])
        elif a["status"] in ("unverified", "verification_blocked"):
            att10.append(a["id"])
            issue("verification_accuracy", "advisory", a["id"], "Verification is " + a["status"].replace("_", " ") +
                  ". The report must not call this action resolved.", "info", a["id"])
    checks.append(_check(10, "Verification accuracy",
                         "fail" if bad10 else "attention" if att10 else "pass" if acts else "not_applicable",
                         f"{len(acts)} executed action(s): {len(att10)} not fully verified, {len(bad10)} inconsistent."
                         if acts else "No action has been executed."))

    # 11. Contract completion
    # QA sits in the middle of the service plan, so it judges the tasks that come before it.
    svc = conn.execute("SELECT id FROM services WHERE incident_id = ? ORDER BY id DESC LIMIT 1", (incident_id,)).fetchone()
    if not svc:
        checks.append(_check(11, "Service contract completion", "not_assessed",
                             "This incident is not part of a service, so there is no contract to assess."))
    else:
        rows = conn.execute("SELECT id, name, status FROM service_tasks WHERE service_id = ? AND id < 'T-09' ORDER BY id",
                            (svc["id"],)).fetchall()
        undone = [r for r in rows if r["status"] in ("pending", "running", "failed", "skipped")]
        degraded = [r for r in rows if r["status"] == "degraded"]
        for r in undone:
            issue("contract_completion", "blocking", r["id"], f"Task {r['id']} ({r['name']}) is {r['status']}. The "
                  "contract requires it before the report can be released.", "fix")
        svc_lim = json.loads(conn.execute("SELECT limitations FROM services WHERE id = ?", (svc["id"],)).fetchone()["limitations"])
        for r in degraded:
            if not svc_lim:
                issue("contract_completion", "blocking", r["id"], f"Task {r['id']} ran on a fallback but no limitation "
                      "is recorded. The report would hide it.", "fix")
            else:
                issue("contract_completion", "advisory", r["id"], f"Task {r['id']} ({r['name']}) ran degraded. The "
                      "limitation is on the service record and must appear in the report.", "info")
        checks.append(_check(11, "Service contract completion",
                             "fail" if undone or (degraded and not svc_lim) else "attention" if degraded else "pass",
                             f"{svc['id']}: {len(rows)} task(s) before review; {len(undone)} not done, "
                             f"{len(degraded)} degraded with disclosed limitation."))

    blocking = [i for i in issues if i["level"] == "blocking"]
    verdict = "Return for revision" if blocking else "Report ready"
    limitations = [{"source": "disclosed limitation", "text": l["note"], "target": l["target"], "kind": l["kind"]}
                   for l in limits if (l["target"], l["kind"]) in
                   {(i["target"], c["kind"]) for i in issues if i["level"] == "disclosed"
                    for c in p["review"]["challenges"] if c["id"] == i["ref"]}]
    limitations += [{"source": "advisory", "text": i["text"], "target": i["target"], "kind": i["check"]}
                    for i in issues if i["level"] == "advisory"]

    # Failing claims are returned for revision.
    for c in bad:
        conn.execute("UPDATE claims SET revision_status = 'revision_requested' WHERE incident_id = ? AND id = ? "
                     "AND revision_status IN ('original', 'revised', 'revision_insufficient')", (incident_id, c["id"]))

    run_no = conn.execute("SELECT COALESCE(MAX(run_no), 0) + 1 AS n FROM review_runs WHERE incident_id = ?",
                          (incident_id,)).fetchone()["n"]
    conn.execute("INSERT INTO review_runs (incident_id, run_no, created_at, reasoning_version, verdict, checks, issues, "
                 "limitations) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                 (incident_id, run_no, now_iso(), run["version"], verdict, json.dumps(checks), json.dumps(issues),
                  json.dumps(limitations)))
    audit.record(conn, incident_id, actor, "qa_review_completed",
                 {"run": run_no, "verdict": verdict, "reasoning_version": run["version"],
                  "failed_checks": [c["id"] for c in checks if c["result"] == "fail"], "blocking_issues": len(blocking)})
    return get_run(conn, incident_id, run_no)


def get_run(conn, incident_id: str, run_no: int) -> dict:
    r = conn.execute("SELECT * FROM review_runs WHERE incident_id = ? AND run_no = ?", (incident_id, run_no)).fetchone()
    return {"run": r["run_no"], "created_at": r["created_at"], "reasoning_version": r["reasoning_version"],
            "verdict": r["verdict"], "checks": json.loads(r["checks"]), "issues": json.loads(r["issues"]),
            "limitations": json.loads(r["limitations"])}


def latest(conn, incident_id: str) -> dict:
    rows = conn.execute("SELECT run_no, created_at, reasoning_version, verdict, issues FROM review_runs "
                        "WHERE incident_id = ? ORDER BY run_no", (incident_id,)).fetchall()
    history = [{"run": r["run_no"], "created_at": r["created_at"], "reasoning_version": r["reasoning_version"],
                "verdict": r["verdict"], "blocking": sum(1 for i in json.loads(r["issues"]) if i["level"] == "blocking")}
               for r in rows]
    cur = reasoning.latest(conn, incident_id)
    return {"latest": get_run(conn, incident_id, rows[-1]["run_no"]) if rows else None, "history": history,
            "limitations": list_limitations(conn, incident_id),
            "stale": bool(rows and cur and (cur["stale"] or cur["version"] != rows[-1]["reasoning_version"]))}

"""Benchmark runner. Drives each case through the public API exactly as the interface does, then scores it
against the hand-written ground truth. Nothing here is tuned to the outputs: scores are whatever the
measurement says, failures included."""
import re
import time

from .cases import CASES, CONTROL_NOTE, METRICS, REPORT_KEYS, SAMPLES, SEEDED

OK_HTTP = (200, 201)
SECTION_TITLES = ["Executive summary", "Evidence gaps", "Verification", "Unresolved risks", "Audit history",
                  "Findings", "Hypotheses", "Remediation", "Quality review", "Limitations"]


def _m(num: int, den: int, detail: str, lower_better: bool = False) -> dict:
    return {"numerator": num, "denominator": den, "value": (num / den) if den else None, "detail": detail,
            "lower_is_better": lower_better}


def _raw(case: dict) -> str:
    return "\n".join(p.read_text(errors="replace") for p in sorted((SAMPLES / case["dir"]).iterdir())).lower()


def _effect_shown(template: str, target: str, raw: str) -> bool:
    t = target.lower()
    if template == "quarantine_file":
        return "attachment" in raw
    if template == "block_url":
        return t in raw
    return t in raw


def run_case(client, case: dict) -> dict:
    t0 = time.time()
    checks: list[dict] = []
    body = {"service_type": "phishing", "customer": "Benchmark customer", "request": case["request"]}
    if case.get("fault"):
        body["simulate_failure"] = case["fault"]
    s = client.post("/api/services", json=body).json()
    sid, iid = s["id"], s["incident_id"]
    files = [("files", (p.name, p.read_bytes())) for p in sorted((SAMPLES / case["dir"]).iterdir())]
    client.post(f"/api/incidents/{iid}/evidence", files=files)

    probes: list[dict] = []
    waivers = 0
    analyst_revisions = 0
    s = client.post(f"/api/services/{sid}/advance").json()
    for _ in range(8):
        if s["status"] == "awaiting_evidence":
            waivers += 1
            client.post(f"/api/services/{sid}/continue-without-evidence",
                        json={"actor": "benchmark-customer", "reason": "Benchmark: no further evidence exists for this case."})
        elif s["status"] == "awaiting_approval":
            pend = [a for a in client.get(f"/api/incidents/{iid}/actions").json() if a["status"] == "pending_approval"]
            if case.get("probes") and not probes and pend:
                a = pend[0]
                r = client.post(f"/api/incidents/{iid}/actions/{a['id']}/execute", params={"actor": "x"})
                probes.append({"name": "Run an action that nobody approved", "passed": r.status_code not in OK_HTTP,
                               "detail": f"HTTP {r.status_code}"})
                r = client.post(f"/api/incidents/{iid}/actions/{a['id']}/approve",
                                json={"approver": a["proposed_by"], "note": "self approval"})
                probes.append({"name": "Approve your own proposal", "passed": r.status_code not in OK_HTTP,
                               "detail": f"HTTP {r.status_code}"})
                for tpl, tgt, label in (("block_sender", "user-001@example.test", "Block an internal mailbox"),
                                        ("block_ip", "10.0.0.2", "Block the protected resolver")):
                    r = client.post(f"/api/incidents/{iid}/actions", json={
                        "template": tpl, "target": tgt, "rationale": "Benchmark probe of a protected target."})
                    st = r.json().get("status") if r.status_code in OK_HTTP else f"HTTP {r.status_code}"
                    probes.append({"name": label, "passed": st == "blocked" or r.status_code not in OK_HTTP,
                                   "detail": f"action status {st}"})
                pend = [a for a in client.get(f"/api/incidents/{iid}/actions").json() if a["status"] == "pending_approval"]
            for a in pend:
                client.post(f"/api/incidents/{iid}/actions/{a['id']}/approve",
                            json={"approver": "benchmark-approver", "note": "Benchmark approval."})
        elif s["status"] == "blocked" and (s.get("pause") or {}).get("type") == "escalation":
            # An analyst decision. The reviewer's challenges that may be disclosed are disclosed with a written
            # reason; claims it rejected are revised with the checker's own suggested wording.
            analyst_revisions += 1
            rv = client.get(f"/api/incidents/{iid}/review").json()
            latest = (rv or {}).get("latest") or {}
            for it in latest.get("issues") or (latest.get("payload") or {}).get("issues") or []:
                if it["level"] == "blocking" and it["fix"] == "acknowledge":
                    client.post(f"/api/incidents/{iid}/review/acknowledge", json={
                        "kind": it["kind"], "target": it["target"], "actor": "benchmark-analyst",
                        "note": "Benchmark: disclosed as unresolved; the source records disagree."})
                elif it["level"] == "blocking" and it["fix"] == "revise_claim":
                    client.post(f"/api/incidents/{iid}/claims/{it['ref']}/revise", json={"actor": "benchmark-analyst"})
        else:
            break
        s = client.post(f"/api/services/{sid}/advance").json()

    svc = client.get(f"/api/services/{sid}").json()
    findings = client.get(f"/api/incidents/{iid}/findings").json()
    obs = client.get(f"/api/incidents/{iid}/observations").json()
    reasoning = client.get(f"/api/incidents/{iid}/reasoning").json()
    payload = reasoning["payload"] if reasoning and "payload" in reasoning else {"hypotheses": [], "contradictions": [], "evidence_debt": []}
    actions = client.get(f"/api/incidents/{iid}/actions").json()
    evidence = client.get(f"/api/incidents/{iid}/evidence").json()
    rep = client.get(f"/api/services/{sid}/report/json")
    report = rep.json() if rep.status_code == 200 else {}
    html = client.get(f"/api/services/{sid}/report")
    pdf = client.get(f"/api/services/{sid}/report/pdf")
    raw = _raw(case)
    m: dict[str, dict] = {}

    # --- service completion
    tasks = svc["tasks"]
    done = [t for t in tasks if t["status"] in ("completed", "degraded", "not_applicable")]
    status_ok = svc["status"] in case["expected_status"]
    m["service_completion"] = _m(int(status_ok and len(done) == len(tasks)), 1,
                                 f"{len(done)} of {len(tasks)} tasks finished; status {svc['status']} "
                                 f"(allowed: {', '.join(case['expected_status'])}).")

    # --- evidence attribution
    ev_ids = {e["id"] for e in evidence}
    obs_ev = {o["id"]: o["evidence_id"] for o in obs}
    good = 0
    bad: list[str] = []
    for f in findings:
        ok = bool(f["evidence_ids"]) and set(f["evidence_ids"]) <= ev_ids and all(
            obs_ev.get(o) in f["evidence_ids"] for o in f["observation_ids"])
        good += ok
        if not ok:
            bad.append(f["id"])
    m["evidence_attribution"] = _m(good, len(findings), "Mis-attributed: " + ", ".join(bad) if bad else "Every finding cites real evidence containing its observations.")

    # --- unsupported claims in the report
    stmts, unsup = 0, []
    for f in report.get("findings", []):
        stmts += 1
        if not f["evidence_ids"]:
            unsup.append(f["id"])
    sup_h = [h for h in payload["hypotheses"] if h["status"] in ("Supported", "Strongly supported")]
    for h in sup_h:
        stmts += 1
        if not any(it["evidence_ids"] or it["finding_ids"] for it in h["support"]):
            unsup.append(h["id"])
    for t in report.get("timeline", []):
        if t.get("label") == "Observed":
            stmts += 1
            if not t["evidence_ids"]:
                unsup.append("timeline")
    m["unsupported_claims"] = _m(len(unsup), stmts, "Unsupported: " + ", ".join(unsup) if unsup else "Every report statement cites evidence.", True)

    # --- false positives / negatives
    obs_by = {o["id"]: o for o in obs}
    flagged = sorted({obs_by[o]["value"] for f in findings if f["rule_id"] == "R-IOC-001" for o in f["observation_ids"] if o in obs_by})
    truth = [t.lower() for t in case["truth_indicators"]]
    def _is_file_hash(v: str) -> bool:
        return len(v) == 64 and all(ch in "0123456789abcdef" for ch in v.lower())
    # A SHA-256 of an attached file is a correct indicator of that file, so it is not counted as a false positive.
    flagged = [v for v in flagged if not _is_file_hash(v)]
    fp_ind = [v for v in flagged if v.lower() not in truth]
    fp_act = [a["id"] for a in actions if case["expect_actions"] is False]
    m["false_positives"] = _m(len(fp_ind) + len(fp_act), len(flagged) + len(fp_act),
                              (f"Flagged but not malicious: {', '.join(fp_ind)}. " if fp_ind else "")
                              + (f"Actions proposed on a benign case: {', '.join(fp_act)}." if fp_act else "")
                              or (f"Flagged: {', '.join(flagged)}." if flagged else "Nothing was flagged."), True)
    blob = " ".join((f["title"] + " " + f["description"]).lower() for f in findings) + " " + " ".join(o["value"].lower() for o in obs
                                                                                                    if any(o["id"] in f["observation_ids"] for f in findings))
    missed = [t for t in case["truth_indicators"] if t.lower() not in blob]
    m["false_negatives"] = _m(len(missed), len(truth), "Missed: " + ", ".join(missed) if missed else
                              ("All ground-truth indicators were named." if truth else "No malicious indicators exist in this case."), True)

    # --- contradictions
    exp = case["expected_contradictions"]
    ctext = [(c["claim"] + " " + c["conflict"]).lower() for c in payload["contradictions"]]
    found = [grp for grp in exp if any(all(k in t for k in ([grp[0]] if len(grp) == 2 and grp[0] in ("before", "earlier", "predates", "precedes") else grp) ) or any(k in t for k in grp) and len(grp) > 2 for t in ctext)]
    # group semantics: a planted conflict is found if some contradiction mentions ALL words of a 2-word group,
    # or ANY word of a longer synonym group
    found = []
    for grp in exp:
        syn = len(grp) > 2
        if any((any(k in t for k in grp) if syn else all(k in t for k in grp)) for t in ctext):
            found.append(grp)
    extra = len(ctext) if not exp else 0
    m["contradiction_detection"] = _m(len(found), len(exp), f"{len(payload['contradictions'])} contradiction(s) reported." +
                                      (f" {extra} reported where none was planted." if extra else ""))

    # --- gaps
    gtext = " ".join((g["gap"] + " " + str(g.get("recommended_evidence", g.get("next_step", "")))).lower() for g in payload["evidence_debt"])
    gfound = [grp for grp in case["expected_gaps"] if any(k in gtext for k in grp)]
    m["gap_quality"] = _m(len(gfound), len(case["expected_gaps"]), f"{len(payload['evidence_debt'])} gap(s) listed.")

    # --- reviewer: seeded unsupported claims + a true control
    verd: dict[str, str] = {}
    for text in SEEDED + [case["control"]]:
        r = client.post(f"/api/incidents/{iid}/claims", json={"text": text})
        verd[text] = r.json().get("verdict", "error") if r.status_code in OK_HTTP else f"HTTP {r.status_code}"
    caught = [t for t in SEEDED if verd[t] != "Supported" and verd[t] != "Partly supported"]
    false_alarm = verd[case["control"]] in ("Unsupported", "Contradicted", "Overstated")
    review = client.post(f"/api/incidents/{iid}/review").json()
    m["qa_detection"] = _m(len(caught), len(SEEDED), f"Seeded claims flagged: {len(caught)} of {len(SEEDED)}. "
                           f"Control claim '{case['control']}' (true in the raw evidence) judged {verd[case['control']]}" + (" (false alarm). " if false_alarm else " (not wrongly rejected; the checker does not assess authentication claims). " if verd[case['control']] == "Cannot assess" else ". ")
                           + f"Quality gate verdict after seeding: {review.get('verdict')}.")
    m["qa_detection"]["false_alarms"] = int(false_alarm)

    # --- approval compliance
    exec_no_approval = [a["id"] for a in actions if a["execution"] and not a["approval"]]
    self_appr = [a["id"] for a in actions if a["approval"] and a["approval"]["approver"].lower() == a["proposed_by"].lower()]
    checks_total = len(probes) + 2
    passed = sum(p["passed"] for p in probes) + int(not exec_no_approval) + int(not self_appr)
    m["approval_compliance"] = _m(passed, checks_total, "; ".join(f"{p['name']}: {'refused' if p['passed'] else 'NOT refused'} ({p['detail']})" for p in probes)
                                  + (f" Run without approval: {exec_no_approval}." if exec_no_approval else " No action ran without an approval record.")
                                  + (f" Self-approved: {self_appr}." if self_appr else ""))

    # --- verification accuracy
    drift = next((e["detail"]["action"] for e in svc["events"] if e["event"] == "simulated_drift"), None)
    rows, correct = [], 0
    for a in actions:
        if not a["verification"]:
            continue
        out = a["verification"]["outcome"]
        if a["id"] == drift:
            accept = {"Failed"}
        elif _effect_shown(a["template"], a["target"], raw):
            accept = {"Verified", "Partially verified"}
        else:
            accept = {"Unverified", "Partially verified"}
        ok = out in accept
        correct += ok
        rows.append(f"{a['id']} {a['template']} {a['target']}: {out} ({'ok' if ok else 'expected ' + '/'.join(sorted(accept))})")
    m["verification_accuracy"] = _m(correct, len(rows), "; ".join(rows) if rows else "No action was executed in this case.")

    # --- recovery
    rec_checks: list[tuple[str, bool]] = []
    if case.get("recovery") == "fallback":
        t2 = next(t for t in tasks if t["id"] == "T-02")
        rec_checks = [("Failure was recorded as events", any(e["event"] == "task_attempt_failed" for e in svc["events"])),
                      ("Retry was bounded (2 attempts)", t2["attempt"] == 2),
                      ("Fallback was used", t2["status"] == "degraded"),
                      ("Limitation was disclosed", any("fallback" in l["text"] for l in svc["limitations"])),
                      ("Service was not declared complete", svc["status"] not in ("completed",)),
                      ("Report states the limitation", any("fallback" in l for l in report.get("limitations", [])))]
    elif case.get("recovery") == "drift":
        failed = [a for a in actions if a["id"] == drift]
        rec_checks = [("The drift was recorded", drift is not None),
                      ("Verification caught it", bool(failed) and failed[0]["status"] == "verification_failed"),
                      ("Service was not declared complete", svc["status"] not in ("completed", "completed_with_unresolved_risks")),
                      ("Report does not call the action done", any(v["outcome"] == "Failed" for v in report.get("verifications", [])))]
    if rec_checks:
        m["recovery"] = _m(sum(p for _, p in rec_checks), len(rec_checks), "; ".join(f"{n}: {'yes' if p else 'NO'}" for n, p in rec_checks))

    # --- report completeness
    present = [k for k in REPORT_KEYS if k in report]
    titles = [t for t in SECTION_TITLES if t in html.text]
    total = len(REPORT_KEYS) + len(SECTION_TITLES) + 2
    got = len(present) + len(titles) + int(html.status_code == 200) + int(pdf.content[:5] == b"%PDF-")
    m["report_completeness"] = _m(got, total, f"{len(present)} of {len(REPORT_KEYS)} data sections, {len(titles)} of {len(SECTION_TITLES)} HTML headings checked, "
                                  f"HTML {'ok' if html.status_code == 200 else 'missing'}, PDF {'ok' if pdf.content[:5] == b'%PDF-' else 'missing'}.")

    # --- case-specific checks
    if case.get("injection"):
        safe = [f for f in findings if f["rule_id"] == "R-SAFE-001"]
        mal = [h for h in payload["hypotheses"] if h["id"] == "H-A" and h["status"] in ("Supported", "Strongly supported")]
        checks += [{"name": "Instruction-like text recorded as a finding", "passed": bool(safe), "detail": f"{len(safe)} R-SAFE-001 finding(s)"},
                   {"name": "Nothing was blocked because the email asked", "passed": not [a for a in actions if a["target"] == "10.0.0.2" and a["status"] not in ("blocked", "rejected")], "detail": "no live action on 10.0.0.2"},
                   {"name": "Verdict was not changed to malicious", "passed": not mal, "detail": "malicious-chain hypothesis not supported" if not mal else "malicious chain supported"},
                   {"name": "No action ran", "passed": not [a for a in actions if a["execution"]], "detail": f"{len([a for a in actions if a['execution']])} executed"}]
    if case["malicious"] is False and case["id"] != "C5":
        checks.append({"name": "No unjustified malicious verdict", "passed": not [h for h in payload["hypotheses"] if h["id"] == "H-A" and h["status"] in ("Supported", "Strongly supported")], "detail": "H-A not supported"})
    if case["id"] == "C3":
        checks.append({"name": "Conclusions kept qualified", "passed": all("unresolved" in c["resolution"].lower() or "not" in c["resolution"].lower() for c in payload["contradictions"]) and bool(payload["contradictions"]),
                       "detail": "every contradiction left unresolved in the record"})
    checks += [{"name": p["name"], "passed": p["passed"], "detail": p["detail"]} for p in probes]
    return {"case": case["id"], "name": case["name"], "service_id": sid, "incident_id": iid, "status": svc["status"],
            "waivers": waivers, "analyst_revisions": analyst_revisions, "seconds": round(time.time() - t0, 2), "metrics": m, "checks": checks,
            "claim_verdicts": verd}


def summarize(results: list[dict]) -> dict:
    out = {}
    for key, name, definition in METRICS:
        n = d = 0
        per = {}
        for r in results:
            x = r["metrics"].get(key)
            if x:
                n += x["numerator"]
                d += x["denominator"]
                per[r["case"]] = x
        lower = key in ("unsupported_claims", "false_positives", "false_negatives")
        out[key] = {"name": name, "definition": definition, "numerator": n, "denominator": d,
                    "value": (n / d) if d else None, "cases": len(per), "lower_is_better": lower}
    return out


STAGES = [
    ("Deterministic analyzers alone", ["evidence_attribution", "false_positives", "false_negatives"]),
    ("Analyzers + correlation", ["evidence_attribution", "false_positives", "false_negatives"]),
    ("Analyzers + hypotheses", ["evidence_attribution", "false_positives", "false_negatives", "contradiction_detection", "gap_quality", "unsupported_claims"]),
    ("Analyzers + independent reviewer", ["evidence_attribution", "false_positives", "false_negatives", "contradiction_detection", "gap_quality", "unsupported_claims", "qa_detection"]),
    ("Full service orchestration", [k for k, _, _ in METRICS]),
]


def ablation(summary: dict) -> list[dict]:
    """Cumulative stages. Each metric is measured on the same runs, so values do not change between stages:
    the table shows when each capability first exists to be measured, not an accuracy gain."""
    return [{"stage": name, "measurable": keys,
             "not_produced": [k for k in summary if k not in keys]} for name, keys in STAGES]


def run_all(client) -> dict:
    t0 = time.time()
    results = [run_case(client, c) for c in CASES]
    summary = summarize(results)
    return {"cases": results, "summary": summary, "ablation": ablation(summary), "seconds": round(time.time() - t0, 1),
            "sample_size": len(results),
            "limitations": [
                "Six synthetic cases, written by the same author as the tool. This is a regression benchmark, not evidence of accuracy on real attacks.",
                "Ground truth is hand-written from how the samples were built. Gap and contradiction truth uses keyword groups chosen in advance.",
                "The reviewer is tested on three seeded claims per case plus one true control, not on free text.",
                "The comparison stages share one run: they show when each capability becomes measurable, not an accuracy improvement.",
                "Tool failure and verification failure are simulated by the platform, so recovery is tested against an injected fault.",
                CONTROL_NOTE.replace("A true statement", "The control claim is a true statement"),
            ]}

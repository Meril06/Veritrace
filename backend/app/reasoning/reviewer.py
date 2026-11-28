"""Independent Reviewer.

It does not take the investigator's conclusions as given. It re-reads the stored evidence,
findings and correlations and checks each conclusion against them:

  * every reference a conclusion makes must exist
  * conclusions must not rest only on inferred links
  * the declared severity must match what the evidence confirms
  * unresolved contradictions and open critical gaps must be named
  * stored analyst claims that fail Claim Check are raised again
  * every story entry is re-verified against its source rows

Challenges are 'blocking' (do not act on the conclusion) or 'advisory' (record and keep in mind).
"""
from .context import SEV, Ctx


def _challenge(target, kind, text, level, recommendation, evidence_ids=()):
    return {"target": target, "kind": kind, "challenge": text, "level": level, "recommendation": recommendation,
            "evidence_ids": sorted(set(evidence_ids))}


def review(ctx: Ctx, hypotheses: list[dict], contradictions: list[dict], debt: list[dict], story: list[dict],
           claims: list[dict]) -> dict:
    out: list[dict] = []
    ev_ids = ctx.evidence_ids()
    finding_ids = {f["id"] for f in ctx.findings}
    corr_ids = {c["id"] for c in ctx.corr}
    obs_ids = set(ctx.obs_by_id())
    status = {h["id"]: h["status"] for h in hypotheses}

    # 1. Hypothesis references and basis
    for h in hypotheses:
        if h["status"] not in ("Supported", "Strongly supported"):
            continue
        broken = []
        for it in h["support"]:
            broken += [x for x in it["evidence_ids"] if x not in ev_ids]
            broken += [x for x in it["finding_ids"] if x not in finding_ids]
            broken += [x for x in it["correlation_ids"] if x not in corr_ids]
        if broken:
            out.append(_challenge(h["id"], "unsupported_claim",
                                  f"{h['id']} cites records that do not exist: {', '.join(sorted(set(broken)))}.",
                                  "blocking", "Rebuild the conclusion from stored evidence."))
        if h["support"] and all(i["basis"] == "inferred" for i in h["support"]):
            out.append(_challenge(h["id"], "weak_link",
                                  f"{h['id']} rests only on inferred links (shared user, device or timing).",
                                  "advisory", "Look for a shared indicator or a direct record before relying on it."))
        crit = [g for g in debt if g["impact"] == "Critical" and h["id"] in g["affects"]]
        if crit:
            out.append(_challenge(
                h["id"], "missing_evidence",
                f"{h['id']} is '{h['status']}' while critical evidence is missing: "
                + "; ".join(g["gap"].lower() for g in crit) + ".",
                "blocking", "Do not take action that depends on this conclusion until those gaps are closed.",
                {e for g in crit for e in g["evidence_ids"]}))

    # 2. Competing hypotheses
    both = [k for k in ("H-A", "H-B") if status.get(k) in ("Supported", "Strongly supported")]
    if len(both) == 2:
        out.append(_challenge("H-A / H-B", "contradiction",
                              "Both the malicious and the legitimate explanation are labelled supported.",
                              "blocking", "Resolve which evidence separates them before concluding."))
    if status.get("H-B") in ("Supported", "Strongly supported") and ctx.find("R-NET-001", "R-IOC-001",
                                                                           min_severity="high"):
        out.append(_challenge("H-B", "contradiction",
                              "The legitimate explanation is supported even though high findings exist.",
                              "blocking", "Explain each high finding before accepting a benign conclusion."))

    # 3. Severity versus confirmed impact
    sev = ctx.incident.get("severity", "medium")
    stems = [a["value"].lower().split(".")[0] for a in ctx.attachments()]
    executed = any(any(s and s in (e["detail"].get("process") or "") for s in stems)
                   for e in ctx.kind("endpoint_event"))
    credential = any(any(w in o["value"].lower() for w in ("login", "credential", "password"))
                     for o in ctx.kind("endpoint_event"))
    confirmed_impact = executed or credential
    top = max((SEV[f["severity"]] for f in ctx.findings), default=0)
    if sev in ("high", "critical") and not confirmed_impact:
        out.append(_challenge(
            "Incident severity", "severity",
            f"Severity is '{sev}', but no record confirms execution, credential loss or data loss. The evidence "
            "shows suspicious indicators" + (" and an allowed connection to a listed address" if ctx.find(
                "R-NET-001", min_severity="high") else "") + ".",
            "advisory", "Keep the severity if risk justifies it, but record that impact is not confirmed."))
    if sev in ("low", "medium") and top >= SEV["high"]:
        out.append(_challenge("Incident severity", "severity",
                              f"Severity is '{sev}', but the analysis produced high-severity findings.",
                              "advisory", "Review whether the declared severity is too low."))

    # 4. Contradictions and provenance
    for c in contradictions:
        level = "blocking" if c["kind"] == "conflict" else "advisory"
        out.append(_challenge(c["id"], "contradiction", f"{c['claim']}: {c['conflict']} ({c['resolution']})",
                              level, "Resolve or document before reporting this as fact.", c["evidence_ids"]))
    if ctx.evidence and all(e["trust_status"] == "unverified" for e in ctx.evidence):
        out.append(_challenge("Evidence", "provenance",
                              "All evidence has unverified provenance. Hashes show the stored bytes, not authenticity.",
                              "advisory", "Record where each item came from."))

    # 5. Analyst claims that failed Claim Check
    for cl in claims:
        if cl["verdict"] in ("Unsupported", "Contradicted", "Overstated"):
            out.append(_challenge(cl["id"], "unsupported_claim",
                                  f"Claim {cl['id']} is {cl['verdict'].lower()}: “{cl['text']}”. "
                                  f"{cl['result'].get('explanation', '')}",
                                  "blocking" if cl["verdict"] == "Contradicted" else "advisory",
                                  cl["result"].get("suggested_correction") or "Revise the claim.",
                                  cl["result"].get("evidence_ids", [])))

    # 6. Re-verify every story entry against its source rows
    by_id = ctx.obs_by_id()
    bad = []
    for e in story:
        if any(x not in ev_ids for x in e["evidence_ids"]) or any(x not in obs_ids for x in e["observation_ids"]) \
                or any(x not in finding_ids for x in e["finding_ids"]) \
                or any(x not in corr_ids for x in e["correlation_ids"]):
            bad.append(e["id"])
        elif e["label"] == "Observed" and not (e["observation_ids"] or e["finding_ids"]):
            bad.append(e["id"])
        elif e["label"] == "Observed" and e["observation_ids"] and e["ts"] \
                and e["ts"] not in {by_id[x]["ts"] for x in e["observation_ids"]}:
            bad.append(e["id"])
        elif e["label"] == "Inferred" and not e["correlation_ids"]:
            bad.append(e["id"])
    if bad:
        out.append(_challenge("Attack Story", "unsupported_claim",
                              f"Story entries do not match their source rows: {', '.join(bad)}.", "blocking",
                              "Rebuild the story."))

    for n, c in enumerate(out, start=1):
        c["id"] = f"RV-{n:03d}"
    blocking = sum(1 for c in out if c["level"] == "blocking")
    return {
        "challenges": out,
        "blocking": blocking,
        "advisory": len(out) - blocking,
        "story_entries_checked": len(story),
        "story_entries_failed": len(bad),
        "verdict": ("Conclusions are not ready to act on." if blocking else
                    "No blocking challenges. Advisory notes remain." if out else "No challenges raised."),
        "independence": "The reviewer re-read stored evidence, findings and correlations. It did not copy the "
                        "investigator's conclusions.",
    }

"""Transparent risk assessment: score 0-100, severity, confidence, classification, brand check.

Every number comes from a fixed rule listed in the output, with the evidence behind each factor.
This is a rule-based heuristic. The score is NOT a probability of compromise, and nothing here calls
a model or fetches a URL: domains are only compared as text against a small local brand list.
"""
import re

from .context import Ctx

POINTS = {"high": 12, "medium": 6, "low": 2, "info": 0}
RULE_CAP = 24
BRAND_POINTS = 25
HYP_POINTS = {"H-A": {"Strongly supported": 20, "Supported": 10},
              "H-B": {"Strongly supported": -10, "Supported": -6}}
NOT_RISK = ("R-SAFE-", "R-INT-", "R-ANL-")
SEVERITY_BANDS = [(25, "Low"), (50, "Medium"), (75, "High"), (101, "Critical")]
BRANDS = ["paypal", "microsoft", "google", "apple", "amazon", "netflix", "dhl", "fedex", "docusign", "dropbox",
          "linkedin", "facebook", "instagram", "outlook", "office365", "adobe", "chase", "wellsfargo"]
LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "@": "a", "$": "s"})

SCORING = {
    "points_per_finding": POINTS, "cap_per_rule": RULE_CAP, "brand_lookalike": BRAND_POINTS,
    "hypothesis_points": HYP_POINTS,
    "severity_bands": {"Low": "0-24", "Medium": "25-49", "High": "50-74", "Critical": "75-100"},
    "confidence_rule": "Evidence source types seen (max 3), minus 1 per blocking evidence gap (max 2), minus 1 for "
                       "recorded contradictions, minus 1 if a fallback parser was used. 3 or more is High, 1-2 Medium, "
                       "0 or less Low. Never High while a blocking gap is open.",
    "floor": "If the malicious-chain hypothesis is Supported or Strongly supported, the score is at least 25.",
    "note": "A transparent rule-based heuristic. It is not a probability and it does not call a model.",
}


def _edit1(a: str, b: str) -> bool:
    """True when a and b differ by exactly one insertion, deletion or substitution."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) > len(b):
        a, b = b, a
    i = 0
    while i < len(a) and a[i] == b[i]:
        i += 1
    return a[i + 1:] == b[i + 1:] if len(a) == len(b) else a[i:] == b[i + 1:]


def registered(host: str) -> tuple[str, str]:
    """(name, registered domain) using the last two labels. A simplification, stated in the output."""
    labels = host.lower().strip(".").split(".")
    if len(labels) < 2:
        return host.lower(), host.lower()
    return labels[-2], ".".join(labels[-2:])


def brand_check(host: str) -> dict | None:
    name, reg = registered(host)
    if re.fullmatch(r"[0-9.]+", host):
        return None
    norm = name.translate(LEET).replace("rn", "m")
    for b in BRANDS:
        if name == b:
            continue  # the brand's own name; not judged here
        if b in host.lower().replace("-", ".").split("."):
            return {"brand": b, "host": host, "reason": f"Host has a label equal to '{b}' but belongs to {reg}."}
        parts = [p.translate(LEET).replace("rn", "m") for p in name.split("-")]
        if len(name) > len(b) and (b in norm or any(p == b or _edit1(p, b) for p in parts)):
            return {"brand": b, "host": host, "reason": f"Domain name '{name}' embeds or imitates the brand '{b}'."}
        if norm == b or _edit1(norm, b):
            return {"brand": b, "host": host, "reason": f"Domain name '{name}' is a near spelling of '{b}'."}
    return None


def build(ctx: Ctx, hypotheses: list[dict], gaps: list[dict], contradictions: list[dict]) -> dict:
    factors: list[dict] = []
    by_rule: dict[str, int] = {}
    for f in ctx.findings:
        if f["rule_id"].startswith(NOT_RISK) or f["severity"] == "info":
            continue
        pts = POINTS[f["severity"]]
        room = RULE_CAP - by_rule.get(f["rule_id"], 0)
        pts = min(pts, max(room, 0))
        by_rule[f["rule_id"]] = by_rule.get(f["rule_id"], 0) + pts
        if pts:
            factors.append({"kind": "finding", "label": f["title"], "points": pts, "finding_ids": [f["id"]],
                            "evidence_ids": f["evidence_ids"], "rule_id": f["rule_id"]})

    hosts: dict[str, set[str]] = {}
    for o in ctx.obs:
        if o["kind"] in ("domain", "url"):
            h = o["value"] if o["kind"] == "domain" else (o["detail"] or {}).get("host")
            if h:
                hosts.setdefault(h.lower(), set()).add(o["evidence_id"])
    brand_hits = []
    for h, ev in sorted(hosts.items()):
        hit = brand_check(h)
        if hit:
            hit["evidence_ids"] = sorted(ev)
            brand_hits.append(hit)
    if brand_hits:
        factors.append({"kind": "brand", "label": "Possible brand impersonation: " + "; ".join(
            f"{h['host']} resembles {h['brand']}" for h in brand_hits), "points": BRAND_POINTS, "finding_ids": [],
            "evidence_ids": sorted({e for h in brand_hits for e in h["evidence_ids"]}), "rule_id": "BRAND-001"})

    suspicious_now = bool(brand_hits) or any(f["points"] >= 6 for f in factors)
    for h in hypotheses:
        pts = HYP_POINTS.get(h["id"], {}).get(h["status"])
        if pts and pts < 0 and suspicious_now:
            continue  # "appears legitimate" is not credited while something suspicious is on record
        if pts:
            ids = sorted({e for i in h["support"] for e in i["evidence_ids"]})
            factors.append({"kind": "hypothesis", "label": f"{h['title']}: {h['status']}", "points": pts,
                            "finding_ids": [], "evidence_ids": ids, "rule_id": h["id"]})

    raw = sum(f["points"] for f in factors)
    score = max(0, min(100, raw))
    ha0 = next((h["status"] for h in hypotheses if h["id"] == "H-A"), "Unresolved")
    floor_applied = ha0 in ("Supported", "Strongly supported") and score < 25
    if floor_applied:
        score = 25  # a supported malicious-chain hypothesis never reads as Low; disclosed in the output
    severity = next(name for limit, name in SEVERITY_BANDS if score < limit)

    types = {e.get("source_type") for e in ctx.evidence if e.get("source_type")}
    blocking = [g for g in gaps if g["blocks_action"]]
    fallback = any(f["rule_id"] == "R-ANL-001" for f in ctx.findings)
    c = min(len(types), 3) - min(len(blocking), 2) - (1 if contradictions else 0) - (1 if fallback else 0)
    confidence = "High" if c >= 3 else "Medium" if c >= 1 else "Low"
    if blocking and confidence == "High":
        confidence = "Medium"

    ha = next((h["status"] for h in hypotheses if h["id"] == "H-A"), "Unresolved")
    hb = next((h["status"] for h in hypotheses if h["id"] == "H-B"), "Unresolved")
    rules = {f["rule_id"] for f in ctx.findings if SEV_OK(f)}
    if ctx.incident.get("category") == "malware":
        hd = next((h["status"] for h in hypotheses if h["id"] == "H-D"), "Unresolved")
        hc = next((h["status"] for h in hypotheses if h["id"] == "H-C"), "Unresolved")
        if ha in ("Supported", "Strongly supported"):
            cls = ("Suspected loader or downloader script" if hd in ("Supported", "Strongly supported")
                   else "Suspected malicious script")
        elif hc in ("Supported", "Strongly supported"):
            cls = "Script uses administrative techniques (not shown to be malicious)"
        elif hb in ("Supported", "Strongly supported") and score < 25:
            cls = "No threat established (appears legitimate)"
        else:
            cls = "Undetermined: evidence is not enough to classify"
    elif ctx.incident.get("category") == "account":
        if ha in ("Supported", "Strongly supported"):
            cls = ("Suspected account takeover with a privileged account" if any(
                h["id"] == "H-D" and h["status"] in ("Supported", "Strongly supported") for h in hypotheses)
                else "Suspected account takeover")
        elif any(h["id"] == "H-C" and h["status"] in ("Supported", "Strongly supported") for h in hypotheses):
            cls = "Guessing attempts without a successful sign-in"
        elif hb in ("Supported", "Strongly supported") and score < 25:
            cls = "No threat established (appears legitimate)"
        else:
            cls = "Undetermined: evidence is not enough to classify"
    elif ha in ("Supported", "Strongly supported"):
        if brand_hits and any(r.startswith(("R-EMAIL", "R-URL")) for r in rules):
            cls = "Phishing with brand impersonation"
        elif any(r.startswith("R-FILE") for r in rules) or any("attachment" in f["title"].lower() for f in ctx.findings if SEV_OK(f)):
            cls = "Phishing with a suspicious attachment"
        elif any(r.startswith(("R-EMAIL", "R-URL")) for r in rules) or brand_hits:
            cls = "Phishing (credential or payment lure)"
        else:
            cls = "Suspected malicious activity"
    elif brand_hits:
        cls = "Possible brand impersonation (unconfirmed)"
    elif hb in ("Supported", "Strongly supported") and score < 25:
        cls = "No threat established (appears legitimate)"
    else:
        cls = "Undetermined: evidence is not enough to classify"
    if any(f["rule_id"] == "R-SAFE-001" for f in ctx.findings) and score < 25:
        cls = "Evidence contains instruction-like text (recorded as data, not obeyed)"
    verdict = ("Suspicious" if score >= 25 else "No threat established") if ha != "Strongly supported" else "Likely malicious"
    if verdict == "Likely malicious" and confidence == "Low":
        verdict = "Suspicious (low confidence)"
    if verdict == "Suspicious" and confidence == "Low":
        verdict = "Suspicious (low confidence)"

    positives = [{"label": f["title"], "evidence_ids": f["evidence_ids"]} for f in ctx.findings
                 if f["severity"] in ("medium", "high") and not f["rule_id"].startswith(NOT_RISK)]
    negatives = [{"label": i["text"], "evidence_ids": i["evidence_ids"]}
                 for h in hypotheses if h["id"] in ("H-B", "H-C") for i in h["support"]]
    missing = [{"gap": g["gap"], "recommended_evidence": g["recommended_evidence"], "blocks_completion": g["blocks_completion"]}
               for g in gaps]
    missing.append({"gap": "No live reputation or threat-feed lookup was made",
                    "recommended_evidence": "Check the indicator in a reputation service you are authorised to use and add the result.",
                    "blocks_completion": False, "always_present": True})
    from ..analysis.url_analyzer import SHORTENERS
    urls = [o for o in ctx.obs if o["kind"] == "url"]
    if urls:
        short = [u for u in urls if ((u["detail"] or {}).get("host") or "").lower() in SHORTENERS]
        missing.append({"gap": "Redirect chain was not followed" + (" (a URL shortener is present, so the final destination is unknown)" if short else ""),
                        "recommended_evidence": "Links are never visited. Check where the link leads in an isolated, authorised environment, or supply proxy or DNS logs that show it.",
                        "blocks_completion": False, "always_present": True})
    steps = []
    if brand_hits:
        steps.append("Do not open the link. Confirm with the impersonated brand through its official channel.")
    steps += [f"Obtain: {g['recommended_evidence']}" for g in missing if g.get("blocks_completion")]
    if score >= 50:
        steps.append("Review the proposed response actions and approve or reject each one. Nothing runs without approval.")
    if confidence == "Low" and score >= 25:
        steps.append("Gather more evidence before containment: confidence is low.")
    if not steps:
        steps.append("No action is needed on this evidence. Re-run if new evidence arrives.")
    return {"score": score, "next_steps": steps, "raw_points": raw, "severity": severity, "confidence": confidence,
            "confidence_inputs": {"source_types": sorted(types), "blocking_gaps": len(blocking),
                                  "contradictions": len(contradictions), "fallback_parser": fallback},
            "classification": cls, "verdict": verdict, "factors": sorted(factors, key=lambda f: -f["points"]),
            "brand_matches": brand_hits, "positive_signals": positives, "negative_signals": negatives,
            "missing_evidence": missing, "scoring": SCORING, "floor_applied": floor_applied,
            "method": ("Rule-based; no model was used and nothing was looked up online." if ctx.incident.get("category") == "account"
                       else "Rule-based; no model was used and no URL was fetched."),
            "brand_note": ("Brand checks apply to links and do not apply to sign-in investigations."
                           if ctx.incident.get("category") == "account"
                           else "Compared as text against a local list of well-known brands. No live lookup was made.")}


def SEV_OK(f: dict) -> bool:
    return f["severity"] in ("medium", "high") and not f["rule_id"].startswith(NOT_RISK)

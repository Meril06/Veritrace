"""Optional AI-drafted plain-language brief.

Off by default. It is only available when BOTH are set: VERITRACE_AI=on and ANTHROPIC_API_KEY. It is the one place in the
product that can reach the network, so it is explicit, opt-in and recorded in the incident's audit chain.

Rules that keep it honest:
  * the model only sees the stored findings, hypothesis labels and gaps (synthetic data), never raw evidence files;
  * the draft is labelled "AI-drafted", is never stored as evidence and never changes a finding, score or label;
  * any record ID the model cites that is not in the facts it was given makes the draft rejected, and the
    rule-based brief is returned instead;
  * if the key is missing, the call fails or the draft is rejected, the rule-based brief is returned and says why.
"""
import hashlib
import json
import os
import re
import urllib.request

from . import audit
from .reasoning import engine as reasoning
from .reasoning.context import load_ctx

MODEL = os.environ.get("VERITRACE_AI_MODEL", "claude-sonnet-4-5")
URL = "https://api.anthropic.com/v1/messages"
ID_RE = re.compile(r"\b[A-Z]{1,4}-\d{2,4}\b")
SYSTEM = ("You write a short plain-language briefing for a security manager. Use ONLY the JSON facts given. "
          "Do not add facts, numbers or record IDs that are not in the JSON. Do not say anything is confirmed. "
          "Mention the leading hypothesis label exactly as given, the main evidence gaps, and that the result is rule-based. "
          "Maximum 150 words, plain text, no headings.")


def available() -> bool:
    return os.environ.get("VERITRACE_AI", "").lower() == "on" and bool(os.environ.get("ANTHROPIC_API_KEY"))


def facts(conn, incident_id: str) -> dict:
    ctx = load_ctx(conn, incident_id)
    run = reasoning.latest(conn, incident_id)
    payload = run["payload"] if run else {"hypotheses": [], "evidence_debt": []}
    return {
        "incident_id": incident_id,
        "findings": [{"id": f["id"], "title": f["title"], "severity": f["severity"]} for f in ctx.findings][:30],
        "hypotheses": [{"title": h["title"], "label": h["status"]} for h in payload["hypotheses"]],
        "evidence_gaps": [g.get("title") or g.get("text") or str(g) for g in payload["evidence_debt"]][:10],
    }


def rule_based(f: dict, why: str) -> dict:
    lead = f["hypotheses"][0] if f["hypotheses"] else None
    text = (f"{len(f['findings'])} finding(s) were recorded for {f['incident_id']}. "
            + (f"Hypotheses are rated by fixed rules, for example '{lead['title']}': {lead['label']}. " if lead else "No reasoning run yet. ")
            + (f"{len(f['evidence_gaps'])} evidence gap(s) remain. " if f["evidence_gaps"] else "No evidence gaps are listed. ")
            + "This result is rule-based, not a confirmed conclusion.")
    return {"source": "rule-based", "label": "Rule-based summary", "text": text, "note": why}


def _call(f: dict) -> str:
    body = json.dumps({"model": MODEL, "max_tokens": 400, "system": SYSTEM,
                       "messages": [{"role": "user", "content": json.dumps(f)}]}).encode()
    req = urllib.request.Request(URL, data=body, method="POST", headers={
        "x-api-key": os.environ["ANTHROPIC_API_KEY"], "anthropic-version": "2023-06-01",
        "content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=20) as r:  # nosec B310 - fixed https URL
        data = json.loads(r.read())
    return "".join(b.get("text", "") for b in data.get("content", []) if b.get("type") == "text").strip()


def valid(text: str, f: dict) -> str | None:
    """Return a reason if the draft must be rejected, else None."""
    if not text:
        return "the model returned nothing"
    known = set(ID_RE.findall(json.dumps(f)))
    stray = sorted(set(ID_RE.findall(text)) - known)
    if stray:
        return f"the draft cited IDs that are not in the records: {', '.join(stray)}"
    if re.search(r"\bconfirmed\b", text, re.I) and not re.search(r"\b(not|never|un)\W*confirmed", text, re.I):
        return "the draft claimed something was confirmed"
    return None


def brief(conn, incident_id: str, call=_call) -> dict:
    f = facts(conn, incident_id)
    if not available():
        return rule_based(f, "AI drafting is off. Set VERITRACE_AI=on and ANTHROPIC_API_KEY to enable it.")
    digest = hashlib.sha256(json.dumps(f, sort_keys=True).encode()).hexdigest()
    try:
        text = call(f)
    except Exception as e:  # noqa: BLE001 - any failure falls back and is recorded
        audit.record(conn, incident_id, "ai_brief", "ai_brief_failed", {"error": type(e).__name__, "facts_sha256": digest})
        return rule_based(f, f"The AI call failed ({type(e).__name__}); showing the rule-based summary.")
    bad = valid(text, f)
    if bad:
        audit.record(conn, incident_id, "ai_brief", "ai_brief_rejected", {"reason": bad, "facts_sha256": digest})
        return rule_based(f, f"The AI draft was rejected: {bad}.")
    audit.record(conn, incident_id, "ai_brief", "ai_brief_generated",
                 {"model": MODEL, "facts_sha256": digest, "draft_sha256": hashlib.sha256(text.encode()).hexdigest()})
    return {"source": "ai", "label": "AI-drafted. Not evidence. Check against the findings.", "text": text, "note": f"Model: {MODEL}"}

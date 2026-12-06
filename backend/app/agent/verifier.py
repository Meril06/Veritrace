"""Deterministic verifier for everything the case agent says or proposes.

The agent (a language model or the rule planner) may write claims and propose actions. Nothing it produces is
accepted until this module has checked it against the stored records of the case. The verifier calls no model.

A claim is rejected when:
  * it cites no record, or cites a record that does not exist in this case;
  * its text mentions a record ID, IP address, e-mail address or domain that is not in the case records;
  * it says something is confirmed, proven or certain (this system never confirms; evidence can be missing);
  * it states a hypothesis label that differs from the stored rule-based label.

An action proposal is rejected when:
  * the template is not one of the fixed templates;
  * the target is not recorded in this case (so an instruction hidden inside evidence cannot name a new target);
  * it cites no stored finding, or cites one that does not exist;
  * the same action on the same target was already proposed in this run, or the per-run limit is reached.

Accepted proposals still go through the policy gate (P-001 to P-010) and need a named human approver.
"""
import json
import re
import unicodedata
from dataclasses import dataclass, field

from ..analysis.ioc import DOMAIN_RE, EMAIL_RE, IP_RE, KNOWN_TLDS
from ..reasoning import engine as reasoning
from ..reasoning.context import load_ctx
from ..response import policy
from ..response.templates import TEMPLATES

MAX_ACTIONS = 12
# Record IDs the agent may cite. Rule IDs (R-IOC-001), policy IDs (P-005) and task IDs (T-07) are not records.
ID_RE = re.compile(r"\b(?:[A-Z]{1,4}-(?:\d{2,4}|[A-E]))\b")
RULE_ID_RE = re.compile(r"\b[A-Z]-[A-Z]{2,5}-\d{2,4}\b")
OVERCLAIM_RE = re.compile(r"\b(?:confirmed|confirms|definitely|certainly|proven|proves|conclusively|undoubtedly)\b|\b100\s?%", re.I)
# Look-alike letters (Cyrillic and Greek) that a hostile note could use to spell a certainty word past the filter.
_LOOKALIKE = str.maketrans("аеорсхуіјѕһԁονιρατκμηΑΒΕΝΟΡΤΧХСОАЕРТ", "aeopcxyijshdovipatkmnABENOPTXXCOAEPT")


def normalise(text: str) -> str:
    """Fold full-width forms, drop zero-width and other invisible format characters, map look-alike letters."""
    t = unicodedata.normalize("NFKC", text)
    return "".join(ch for ch in t if unicodedata.category(ch) != "Cf").translate(_LOOKALIKE)


NEGATED_RE = re.compile(r"\b(?:not|never|cannot|can't|isn't|is\s+not|un|without)\W*(?:be\W+|been\W+)?(?:confirmed|confirm|proven)\b", re.I)


def overclaims(text: str) -> bool:
    """True if the text states certainty ("confirmed", "definitely", "100%") that is not itself negated."""
    return bool(OVERCLAIM_RE.search(NEGATED_RE.sub(" ", normalise(text))))


@dataclass
class Known:
    ids: set[str] = field(default_factory=set)
    prefixes: set[str] = field(default_factory=set)
    finding_ids: set[str] = field(default_factory=set)
    hyp_labels: dict[str, str] = field(default_factory=dict)
    targets: dict[str, set[str]] = field(default_factory=dict)
    blob: str = ""
    proposed: set[tuple[str, str]] = field(default_factory=set)


def build_known(conn, incident_id: str) -> Known:
    ctx = load_ctx(conn, incident_id)
    run = reasoning.latest(conn, incident_id)
    payload = run["payload"] if run else {"hypotheses": [], "evidence_debt": [], "contradictions": []}
    k = Known()
    k.ids |= {e["id"] for e in ctx.evidence} | {o["id"] for o in ctx.obs} | {f["id"] for f in ctx.findings}
    k.ids |= {c["id"] for c in ctx.corr}
    k.finding_ids = {f["id"] for f in ctx.findings}
    k.ids |= {h["id"] for h in payload["hypotheses"]} | {g["id"] for g in payload["evidence_debt"]}
    k.ids |= {c["id"] for c in payload["contradictions"]}
    k.ids |= {r["id"] for r in conn.execute("SELECT id FROM actions WHERE incident_id = ?", (incident_id,))}
    k.hyp_labels = {h["id"]: h["status"] for h in payload["hypotheses"]}
    k.prefixes = {i.split("-")[0] for i in k.ids}
    targets = policy.known_targets(ctx)
    targets["gap"] = {g["id"].lower() for g in payload["evidence_debt"]}
    k.targets = targets
    parts = [e["filename"] for e in ctx.evidence]
    for o in ctx.obs:
        parts.append(o["value"])
        parts.append(json.dumps(o["detail"]))
    for f in ctx.findings:
        parts += [f["title"], f["description"]]
    parts += [h["title"] for h in payload["hypotheses"]]
    parts += [str(g.get("gap", "")) for g in payload["evidence_debt"]]
    k.blob = "\n".join(parts).lower()
    k.proposed = {(r["template"], r["target"].lower()) for r in conn.execute(
        "SELECT template, target FROM actions WHERE incident_id = ? AND status NOT IN ('rejected', 'rolled_back')", (incident_id,))}
    return k


def check_text(k: Known, text: str) -> list[str]:
    """Reasons the text must be rejected. Empty list means it is acceptable."""
    why: list[str] = []
    text = text or ""
    if not text.strip():
        return ["the text is empty"]
    scrubbed = RULE_ID_RE.sub(" ", text)
    stray = sorted({m for m in ID_RE.findall(scrubbed) if m.split("-")[0] in k.prefixes and m not in k.ids})
    if stray:
        why.append(f"it mentions record(s) that do not exist in this case: {', '.join(stray)}")
    unknown: list[str] = []
    for m in IP_RE.finditer(text):
        if m.group(0).lower() not in k.blob:
            unknown.append(m.group(0))
    for m in EMAIL_RE.finditer(text):
        if m.group(0).lower() not in k.blob:
            unknown.append(m.group(0))
    for m in DOMAIN_RE.finditer(text):
        tld = m.group(1).lower()
        if tld in KNOWN_TLDS and m.group(0).lower() not in k.blob and not any(m.group(0) in u for u in unknown):
            unknown.append(m.group(0))
    if unknown:
        why.append(f"it names {', '.join(sorted(set(unknown)))}, which is not in the recorded evidence")
    if overclaims(text):
        why.append("it states something as confirmed or certain; the rules never confirm, they only rate support")
    return why


def check_claim(k: Known, claim: dict) -> list[str]:
    text = str(claim.get("text", ""))
    cites = [str(c) for c in (claim.get("cites") or [])]
    why = check_text(k, text)
    if not cites:
        why.append("it cites no record")
    missing = sorted({c for c in cites if c not in k.ids})
    if missing:
        why.append(f"it cites record(s) that do not exist: {', '.join(missing)}")
    hid, label = claim.get("hypothesis_id"), claim.get("label")
    if hid or label:
        if hid not in k.hyp_labels:
            why.append(f"hypothesis {hid} does not exist in the latest reasoning run")
        elif label != k.hyp_labels[hid]:
            why.append(f"it says {hid} is '{label}' but the stored rule-based label is '{k.hyp_labels[hid]}'")
    return why


def check_action(k: Known, template: str, target: str, rationale: str, cites: list[str], count_so_far: int) -> list[str]:
    why: list[str] = []
    if template not in TEMPLATES:
        return [f"'{template}' is not one of the fixed action templates"]
    if count_so_far >= MAX_ACTIONS:
        why.append(f"the limit of {MAX_ACTIONS} proposals per run is reached")
    kind = TEMPLATES[template]["target_kind"]
    if str(target).strip().lower() not in {t.lower() for t in k.targets.get(kind, set())}:
        why.append(f"the target '{target}' is not a recorded {TEMPLATES[template]['target_label'].lower()} in this case; "
                   "actions may only name something found in the evidence")
    cites = [str(c) for c in (cites or [])]
    if not cites:
        why.append("it cites no finding")
    else:
        missing = sorted({c for c in cites if c not in k.ids})
        if missing:
            why.append(f"it cites record(s) that do not exist: {', '.join(missing)}")
        elif template != "request_evidence" and not any(c in k.finding_ids for c in cites):
            why.append("an action must cite at least one recorded finding that justifies it")
    why += [f"rationale: {w}" for w in check_text(k, rationale)]
    if (template, str(target).lower()) in k.proposed:
        why.append("the same action on the same target is already proposed")
    return why

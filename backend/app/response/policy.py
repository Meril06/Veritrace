"""Safety / Policy Gate.

Decides whether an action may even be put in front of an approver. The gate never
approves anything: a passing action still needs a named human to approve it.

Rules are fixed and listed in RULES. Each evaluation returns every rule with its result,
so the reason for a block is always visible.
"""
import ipaddress

from ..reasoning.context import Ctx
from .templates import TEMPLATES

INTERNAL_NETS = [ipaddress.ip_network(n) for n in
                 ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16")]
INTERNAL_MAIL_SUFFIXES = ("@example.test", "@example.com", "@example.org")  # the customer's own domain
PROTECTED_IPS = {"10.0.0.2"}          # internal resolver in the demo network
PROTECTED_DEVICES = {"dc-01", "dc-02"}  # domain controllers
PROTECTED_USER_PREFIXES = ("admin", "svc-", "root")
LEADING = ("Supported", "Strongly supported")

RULES = [
    ("P-001", "Reasoning must have been run for this incident."),
    ("P-002", "Reasoning must be current, not out of date with the evidence."),
    ("P-003", "The target must appear in this incident's recorded observations."),
    ("P-004", "Protected systems and accounts cannot be targeted."),
    ("P-005", "Blocking and quarantine need a recorded finding of at least medium severity on the target."),
    ("P-006", "High-risk actions need a leading hypothesis and no blocking reviewer challenge."),
    ("P-007", "Medium-risk actions need a leading hypothesis."),
    ("P-008", "The same action on the same target cannot be active twice."),
    ("P-009", "A closed incident accepts no new actions."),
    ("P-010", "Every action needs approval from a named person other than the proposer."),
]
SEV = {"info": 0, "low": 1, "medium": 2, "high": 3}


def known_targets(ctx: Ctx) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {"ip": set(), "domain": set(), "file_hash": set(), "device": set(), "user": set(),
                                "gap": set(), "url": set(), "email_address": set()}
    for o in ctx.obs:
        if o["kind"] in out:
            out[o["kind"]].add(o["value"].lower())
        if o["kind"] == "network_connection" and o["detail"].get("dst_ip"):
            out["ip"].add(o["detail"]["dst_ip"])
        if o["kind"] == "attachment" and o["detail"].get("sha256"):
            out["file_hash"].add(o["detail"]["sha256"].lower())
    return out


def backed(ctx: Ctx, kind: str, target: str, floor: str = "medium") -> bool:
    """Public form of the backing check: does a finding of at least this severity name the target?"""
    return _backed(ctx, kind, target, SEV[floor])


def _protected(kind: str, target: str) -> str | None:
    t = target.lower()
    if kind == "ip":
        try:
            if any(ipaddress.ip_address(t) in n for n in INTERNAL_NETS):
                return "internal address"
        except ValueError:
            pass
        if t in PROTECTED_IPS:
            return "protected resolver"
    if kind == "email_address" and t.endswith(INTERNAL_MAIL_SUFFIXES):
        return "internal mailbox"
    if kind == "device" and t in PROTECTED_DEVICES:
        return "domain controller"
    if kind == "user" and t.startswith(PROTECTED_USER_PREFIXES):
        return "privileged or service account"
    return None


def _backed(ctx: Ctx, kind: str, target: str, floor: int = SEV["medium"]) -> bool:
    t = target.lower()
    # A URL or sender is backed when a finding of at least medium severity names its host or domain.
    if kind == "url":
        host = next((str(o["detail"].get("host", "")).lower() for o in ctx.obs
                     if o["kind"] == "url" and o["value"].lower() == t), "")
        if host and _backed(ctx, "domain", host, floor):
            return True
    if kind == "email_address" and "@" in t and _backed(ctx, "domain", t.split("@")[-1], floor):
        return True
    for f in ctx.findings:
        if SEV[f["severity"]] < floor:
            continue
        if t in f["description"].lower() or t in f["title"].lower():
            return True
        for oid in f["observation_ids"]:
            o = next((x for x in ctx.obs if x["id"] == oid), None)
            if o and (o["value"].lower() == t or str(o["detail"].get("dst_ip", "")).lower() == t
                      or str(o["detail"].get("sha256", "")).lower() == t):
                return True
    return False


def evaluate(template_id: str, target: str, ctx: Ctx, payload: dict | None, stale: bool,
             active: list[tuple[str, str]]) -> dict:
    """active: (template_id, target) pairs already proposed-and-live for this incident."""
    t = TEMPLATES[template_id]
    kind, risk = t["target_kind"], t["risk"]
    results: list[dict] = []
    override_ok = True

    def rule(rid: str, ok: bool, note: str, overridable: bool = False):
        nonlocal override_ok
        text = dict(RULES)[rid]
        results.append({"rule": rid, "text": text, "result": "pass" if ok else "fail", "note": note})
        if not ok and not overridable:
            override_ok = False

    rule("P-001", payload is not None, "Reasoning has run." if payload else "No reasoning run exists.")
    rule("P-002", payload is not None and not stale,
         "Reasoning matches the current evidence." if payload and not stale else
         "Evidence changed since the last reasoning run." if payload else "No reasoning run exists.")
    targets = known_targets(ctx)
    present = target.lower() in {x.lower() for x in targets.get(kind, set())} if kind != "gap" else \
        bool(payload) and target in {g["id"] for g in payload["evidence_debt"]}
    rule("P-003", present, f"{target} is in the recorded evidence." if present else
         f"{target} is not in the recorded evidence.")
    why = _protected(kind, target) if kind != "gap" else None
    rule("P-004", why is None, "Not a protected system." if why is None else f"{target} is a {why}.")
    if template_id in ("block_ip", "block_domain", "block_url", "block_sender", "quarantine_file"):
        ok = _backed(ctx, kind, target)
        rule("P-005", ok, "A finding of at least medium severity names this target." if ok else
             "No finding of at least medium severity names this target.")
    leading = False
    blocking = 0
    if payload:
        a = next((h for h in payload["hypotheses"] if h["id"] == "H-A"), None)
        leading = bool(a and a["status"] in LEADING)
        blocking = payload["review"]["blocking"]
    if risk == "high":
        ok = leading and blocking == 0
        rule("P-006", ok, "Leading hypothesis and no blocking challenge." if ok else
             f"Leading hypothesis: {'yes' if leading else 'no'}; blocking reviewer challenges: {blocking}.", True)
    if risk == "medium":
        rule("P-007", leading, "The malicious-chain hypothesis is supported." if leading else
             "The malicious-chain hypothesis is not supported.", True)
    dup = (template_id, target.lower()) in {(a, b.lower()) for a, b in active}
    rule("P-008", not dup, "No active copy." if not dup else "This action on this target is already active.")
    closed = ctx.incident["status"] == "closed"
    rule("P-009", not closed, "Incident is open." if not closed else "Incident is closed.")
    rule("P-010", True, "Approval by a named person other than the proposer will be required.")

    failed = [r for r in results if r["result"] == "fail"]
    if not failed:
        decision = "needs_approval"
    else:
        decision = "blocked"
    return {"decision": decision, "rules": results, "failed": [r["rule"] for r in failed],
            "override_allowed": decision == "blocked" and override_ok,
            "summary": ("Passed every rule. Needs approval before it can run." if decision == "needs_approval"
                        else "Blocked: " + "; ".join(f"{r['rule']} {r['note']}" for r in failed))}

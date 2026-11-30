"""Independent verification of executed actions.

Reads the sandbox state, the audit ledger and the recorded evidence. It does not trust the action's own
execution record or its status. Execution success never implies a verified result.

Checks:
  V1 Executed            the audit ledger holds an execution event for this action
  V2 Correct target      an active sandbox entry names exactly the approved target
  V3 Expected state      the entry is of the kind this template creates, and is still active
  V4 Scope respected     the action created one entry and no more
  V5 No unintended change every sandbox entry traces to an executed action, none touches a protected target
  V6 Expected outcome    replay of the recorded evidence shows what the action was meant to do
  V7 Audit ledger        the hash chain is intact

Outcomes: Verified, Partially verified, Unverified, Failed, Verification blocked.
"""
import json

from .. import audit
from ..db import now_iso
from ..reasoning.context import ALLOWED, load_ctx
from . import policy, sandbox
from .templates import SCOPE, TEMPLATES

STATUS = {"Verified": "verified", "Partially verified": "partly_verified", "Unverified": "unverified",
          "Failed": "verification_failed", "Verification blocked": "verification_blocked"}
EXECUTED_STATES = ("executed", "verified", "partly_verified", "verification_failed", "unverified",
                   "verification_blocked", "rolled_back")


def replay_effect(ctx, template: str, target: str, covered: set[tuple[str, str]] = frozenset()) -> dict:
    t = target.lower()
    conns = ctx.kind("network_connection")
    if template == "block_ip":
        hit = [o for o in conns if str(o["detail"].get("dst_ip", "")).lower() == t]
        allowed = [o for o in hit if str(o["detail"].get("outcome", "")).lower() in ALLOWED]
        others = len(conns) - len(hit)
        if hit:
            return {"result": "pass", "detail": f"Replaying the recorded logs, this rule would have stopped "
                    f"{len(allowed)} allowed connection(s) to {target} ({len(hit)} recorded in all). "
                    f"{others} connection(s) to other destinations are unaffected."}
        tries = [o for o in ctx.kind("signin") if str(o["detail"].get("src_ip", "")).lower() == t]
        if tries:
            won = [o for o in tries if o["detail"].get("outcome") == "success"]
            return {"result": "pass", "detail": f"Replaying the sign-in records, this rule would have refused {len(tries)} "
                    f"sign-in attempt(s) from {target}, including {len(won)} that succeeded. Sign-ins from other addresses "
                    "are unaffected."}
        return {"result": "not_verifiable", "detail": f"No recorded connection to {target}, so the rule's effect cannot be shown."}
    if template == "block_domain":
        hit = [o for o in ctx.kind("dns_query") if o["value"].lower() == t]
        if hit:
            gaps = sorted(o["value"] for o in ctx.kind("email_address")
                          if o["value"].lower().endswith("@" + t) and ("blocked_sender", o["value"].lower()) not in covered)
            if gaps:
                return {"result": "partial", "detail": f"{len(hit)} recorded lookup(s) for {target} would have been "
                        f"blocked. Mail from {', '.join(gaps)} is not blocked by a resolver rule, so the outcome is "
                        "only partly achieved."}
            return {"result": "pass", "detail": f"{len(hit)} recorded lookup(s) for {target} would have been blocked."}
        addr = sorted(o["value"] for o in ctx.kind("email_address") if o["value"].lower().endswith("@" + t))
        extra = (f" The domain appears only in email address(es) {', '.join(addr)}, which a resolver rule does not "
                 "affect.") if addr else ""
        return {"result": "not_verifiable", "detail": f"No recorded lookup for {target}, so the rule's effect "
                f"cannot be shown.{extra}"}
    if template == "block_url":
        hit = [o for o in ctx.kind("url") if o["value"].lower() == t]
        if hit:
            return {"result": "pass", "detail": f"The link appears {len(hit)} time(s) in the recorded message(s) and "
                    "would have been blocked. Whether anyone clicked it is not shown by the evidence."}
        return {"result": "not_verifiable", "detail": f"No recorded message contains {target}."}
    if template == "block_sender":
        hit = [o for o in ctx.kind("email_address") if o["value"].lower() == t]
        if hit:
            roles = ", ".join(sorted({str(o["detail"].get("role", "address")) for o in hit}))
            return {"result": "pass", "detail": f"{target} appears in the recorded message(s) as {roles}; further "
                    "mail from it would be held. Mail already delivered is not removed."}
        return {"result": "not_verifiable", "detail": f"No recorded message uses {target}."}
    if template == "quarantine_file":
        hit = [o for o in ctx.kind("attachment") if str(o["detail"].get("sha256", "")).lower() == t]
        hit += [o for o in ctx.kind("file_hash") if o["value"].lower() == t and (o["detail"] or {}).get("role") == "submitted file"]
        if hit:
            return {"result": "pass", "detail": f"{len(hit)} recorded attachment(s) with this hash would have been "
                    "held in quarantine."}
        return {"result": "not_verifiable", "detail": "No recorded attachment or submitted file has this hash."}
    if template == "isolate_device":
        hit = [o for o in conns if str(o["detail"].get("device", "")).lower() == t]
        if hit:
            return {"result": "pass", "detail": f"{len(hit)} recorded connection(s) from {target} would have been cut off."}
        return {"result": "not_verifiable", "detail": f"No recorded connection from {target} to replay against."}
    signins = [o for o in ctx.kind("signin") if str(o["detail"].get("user", "")).lower() == t]
    if template in ("reset_password", "revoke_sessions", "suspend_account") and signins:
        flagged = {oid for f in ctx.findings if f["rule_id"].startswith("R-AUTH-") and f["severity"] in ("medium", "high")
                   for oid in f["observation_ids"]}
        tss = []
        for f in ctx.findings:
            if f["rule_id"].startswith("R-AUTH-") and f["severity"] in ("medium", "high"):
                ids = [i for i in f["observation_ids"] if i in {o["id"] for o in signins}]
                ids = ids[-1:] if f["rule_id"] == "R-AUTH-001" else ids  # the first of a travel pair is the normal baseline
                tss += [o["ts"] for o in signins if o["id"] in ids and o["ts"]]
        first = min(tss, default=None)
        after = [o for o in signins if first and o["ts"] and o["ts"] >= first and o["detail"].get("outcome") == "success"]
        if not first or not after:
            return {"result": "not_verifiable", "detail": f"No flagged successful sign-in for {target} to replay against."}
        if template == "reset_password" and ("revoked_sessions", t) not in covered and ("suspended_account", t) not in covered:
            return {"result": "partial", "detail": f"A reset would have refused later password sign-ins by {target} "
                    f"({len(after)} success(es) from {first} on). It does not end a session that is already open, and no "
                    "session revocation is active, so the outcome is only partly achieved."}
        what = {"reset_password": "refused", "revoke_sessions": "ended", "suspend_account": "refused"}[template]
        return {"result": "pass", "detail": f"Replaying the sign-in records, this action would have {what} {len(after)} "
                f"successful sign-in(s) or session(s) by {target} from {first} on. Sign-ins by other accounts are unaffected."}
    if template == "reset_password":
        return {"result": "not_verifiable", "detail": "No sign-in records exist, so the effect of a reset cannot be "
                "shown from the evidence."}
    if template == "notify_user":
        return {"result": "not_verifiable", "detail": "A notice is recorded. The evidence cannot show whether the "
                "user read or followed it."}
    return {"result": "not_verifiable", "detail": "The request is recorded. The gap closes only when the records arrive."}




def _chk(name, result, detail):
    return {"check": name, "result": result, "detail": detail}


def run(conn, incident_id: str, a: dict, actor: str) -> dict:
    kind = TEMPLATES[a["template"]]["sandbox_kind"]
    target = a["target"]
    ev = [dict(r) for r in conn.execute("SELECT id, integrity_status FROM evidence WHERE incident_id = ?", (incident_id,))]
    ctx = load_ctx(conn, incident_id)

    # Blocked: the means to verify are unavailable, so no verdict is given in either direction.
    blocked = []
    if not ctx.obs:
        blocked.append("No analysis exists to replay the action against.")
    bad = [e["id"] for e in ev if e["integrity_status"] in ("tampered", "missing")]
    if bad:
        blocked.append(f"Evidence failed its integrity check ({', '.join(bad)}), so replaying it would prove nothing.")
    if blocked:
        return {"at": now_iso(), "outcome": "Verification blocked", "by": actor,
                "checks": [_chk("Verification preconditions", "blocked", " ".join(blocked))],
                "limits": "The action was not judged. Restore the evidence or run the analysis, then verify again."}

    rows = [dict(r) for r in conn.execute(
        "SELECT * FROM sandbox_state WHERE incident_id = ? AND action_id = ?", (incident_id, a["id"]))]
    active = [r for r in rows if r["removed_at"] is None]
    events = [e for e in audit.list_events(conn, incident_id)
              if e["event_type"] == "action_executed" and e["detail"].get("action_id") == a["id"]]
    checks = []
    checks.append(_chk("Executed", "pass" if events else "fail",
                       f"The audit ledger records execution at event {events[-1]['seq']}." if events else
                       "The audit ledger has no execution event for this action."))
    exact = [r for r in active if r["value"] == target]
    checks.append(_chk("Correct target modified", "pass" if exact else "fail",
                       f"The active sandbox entry names exactly {target}." if exact else
                       f"No active sandbox entry names exactly {target}."
                       + (f" Found: {', '.join(r['value'] for r in active)}." if active else "")))
    state_ok = bool(exact) and all(r["kind"] == kind for r in exact)
    checks.append(_chk("Expected state exists", "pass" if state_ok else "fail",
                       f"A {kind.replace('_', ' ')} entry is present and active." if state_ok else
                       f"No active {kind.replace('_', ' ')} entry was found in the sandbox."))
    scope_ok = len(rows) == 1 and rows[0]["value"] == target and rows[0]["kind"] == kind
    checks.append(_chk("Scope respected", "pass" if scope_ok else "fail",
                       f"One entry only. Scope: {SCOPE.get(kind, 'one target')}" if scope_ok else
                       f"The action produced {len(rows)} sandbox entr{'y' if len(rows) == 1 else 'ies'} where one was "
                       "allowed, or the entry differs from the approved target."))

    # Unintended change: every entry must trace to an action that was executed, and none may hit a protected target.
    states = {r["id"]: r["status"] for r in conn.execute("SELECT id, status FROM actions WHERE incident_id = ?", (incident_id,))}
    orphans, protected = [], []
    for r in sandbox.state(conn, incident_id):
        if states.get(r["action_id"]) not in EXECUTED_STATES:
            orphans.append(f"{r['kind']} {r['value']} (action {r['action_id']})")
        if r["removed_at"] is None:
            tk = next((t["target_kind"] for t in TEMPLATES.values() if t["sandbox_kind"] == r["kind"]), None)
            why = policy._protected(tk, r["value"]) if tk else None
            if why:
                protected.append(f"{r['value']} ({why})")
    bad_state = orphans + protected
    checks.append(_chk("No unintended changes", "fail" if bad_state else "pass",
                       "Unexplained or protected sandbox entries: " + "; ".join(bad_state) + "." if bad_state else
                       "Every sandbox entry traces to an executed action. No protected target is affected."))

    covered = {(r["kind"], r["value"].lower()) for r in sandbox.state(conn, incident_id) if r["removed_at"] is None}
    rep = replay_effect(ctx, a["template"], target, covered)
    checks.append(_chk("Expected outcome achieved", rep["result"], rep["detail"]))
    chain = audit.verify_chain(conn, incident_id)
    checks.append(_chk("Audit ledger", "pass" if chain["valid"] else "fail",
                       f"Hash chain intact across {chain['events']} event(s)." if chain["valid"] else
                       f"Chain broken at event {chain['first_broken_seq']}."))

    results = [c["result"] for c in checks]
    hard = [c for c in checks[:5] + checks[6:] if c["result"] == "fail"]
    outcome_check = checks[5]["result"]
    if hard or outcome_check == "fail":
        outcome = "Failed"
    elif outcome_check == "not_verifiable":
        outcome = "Unverified"
    elif outcome_check == "partial":
        outcome = "Partially verified"
    else:
        outcome = "Verified"
    notes = {"Verified": "Every check passed against the sandbox and the recorded evidence.",
             "Partially verified": "The action took effect, but the expected outcome is only partly shown.",
             "Unverified": "The action ran and its state exists, but nothing in the evidence shows its effect. "
                           "Do not report it as resolved.",
             "Failed": "At least one check failed. Do not report this action as successful."}
    return {"at": now_iso(), "outcome": outcome, "by": actor, "checks": checks,
            "limits": notes[outcome] + " Verification replays recorded evidence against the sandbox; it proves "
                      "nothing about a real network."}

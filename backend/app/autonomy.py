"""Autonomy tiers: which agent proposals a named policy may approve, and which always need a person.

The firm runs in one of two modes (an admin setting, default `manual`):
  manual  every action needs a named person other than the proposer. Nothing is automatic.
  tiered  the policy below may approve a narrow class of actions. Everything else still needs a person.

Tier 1 (risk low):    the policy may approve, only when every condition below holds.
Tier 2 (risk medium): one named approver. The policy never approves these.
Tier 3 (risk high):   a named approver, and the gate's override rules still apply. The policy never approves these.

Conditions for a Tier 1 approval (all must hold, each is recorded):
  C1 the mode is tiered;  C2 the action is low risk and reversible;  C3 the policy gate passed with no failed rule;
  C4 the proposer is the case agent;  C5 the leading hypothesis (H-A) is rated Strongly supported;
  C6 for a block, a finding of HIGH severity names the target (the gate itself only needs medium);
  C7 fewer than MAX_AUTO policy approvals so far on this incident.
A policy approval is made by the reserved name `policy:autonomy-v1`, which a person cannot use. It is written to the
audit chain with the conditions, is shown to the customer, executes only in the sandbox like any approved action,
and can be rolled back like any other.
"""
from . import audit
from .db import now_iso
from .reasoning import engine as reasoning
from .reasoning.context import load_ctx
from .response import engine as response
from .response import policy
from .response.templates import TEMPLATES

POLICY_ACTOR = "policy:autonomy-v1"
MODES = ("manual", "tiered")
MAX_AUTO = 8
AGENT_PROPOSERS = {"ai_agent", "service_manager"}
BLOCKS = ("block_ip", "block_domain", "block_url", "block_sender")
TIER = {"low": 1, "medium": 2, "high": 3}
TIER_TEXT = {1: "Tier 1: the policy may approve when every condition holds",
             2: "Tier 2: one named approver; the policy never approves these",
             3: "Tier 3: a named approver and the gate's override rules; the policy never approves these"}


def get_mode(conn) -> str:
    r = conn.execute("SELECT value FROM firm_settings WHERE key = 'autonomy_mode'").fetchone()
    return r["value"] if r and r["value"] in MODES else "manual"


def set_mode(conn, mode: str, actor: str) -> str:
    if mode not in MODES:
        raise ValueError(f"The mode must be one of: {', '.join(MODES)}.")
    conn.execute("INSERT INTO firm_settings (key, value, updated_at, updated_by) VALUES ('autonomy_mode', ?, ?, ?) "
                 "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at, updated_by = excluded.updated_by",
                 (mode, now_iso(), actor))
    return mode


def settings(conn) -> dict:
    r = conn.execute("SELECT updated_at, updated_by FROM firm_settings WHERE key = 'autonomy_mode'").fetchone()
    return {"mode": get_mode(conn), "modes": list(MODES), "max_auto_per_incident": MAX_AUTO, "policy_name": POLICY_ACTOR,
            "tiers": [{"tier": t, "risk": r_, "text": TIER_TEXT[t]} for r_, t in TIER.items()],
            "updated_at": r["updated_at"] if r else None, "updated_by": r["updated_by"] if r else None}


def evaluate(conn, incident_id: str, action: dict) -> dict:
    """Every condition with its result. `eligible` is true only when all pass."""
    tpl = TEMPLATES[action["template"]]
    tier = TIER[tpl["risk"]]
    conds: list[dict] = []

    def c(cid: str, text: str, ok: bool, note: str):
        conds.append({"id": cid, "text": text, "result": "pass" if ok else "fail", "note": note})

    mode = get_mode(conn)
    c("C1", "The firm is in tiered mode.", mode == "tiered", f"Mode is {mode}.")
    c("C2", "The action is low risk and reversible.", tpl["risk"] == "low" and tpl["reversible"],
      f"Risk is {tpl['risk']}; this is a Tier {tier} action.")
    c("C3", "The policy gate passed with no failed rule.", action["status"] == "pending_approval" and not action["gate"]["failed"],
      "The gate passed." if action["status"] == "pending_approval" else f"The gate decided: {action['gate']['summary']}")
    c("C4", "The case agent proposed it.", action["proposed_by"] in AGENT_PROPOSERS, f"Proposed by {action['proposed_by']}.")
    run = reasoning.latest(conn, incident_id)
    lead = next((h for h in run["payload"]["hypotheses"] if h["id"] == "H-A"), None) if run else None
    strong = bool(lead and lead["status"] == "Strongly supported")
    c("C5", "The leading explanation is rated Strongly supported.", strong,
      f"H-A is rated {lead['status']}." if lead else "No reasoning run exists.")
    if action["template"] in BLOCKS:
        ctx = load_ctx(conn, incident_id)
        ok = policy.backed(ctx, tpl["target_kind"], action["target"], "high")
        c("C6", "A high-severity finding names the target.", ok,
          "A high-severity finding names it." if ok else "No high-severity finding names this target.")
    used = conn.execute("SELECT COUNT(*) AS n FROM audit_events WHERE incident_id = ? AND event_type = 'action_auto_approved'",
                        (incident_id,)).fetchone()["n"]
    c("C7", f"Fewer than {MAX_AUTO} automatic approvals so far on this incident.", used < MAX_AUTO, f"{used} used.")
    failed = [x for x in conds if x["result"] == "fail"]
    return {"tier": tier, "tier_text": TIER_TEXT[tier], "eligible": not failed, "conditions": conds,
            "blockers": [f"{x['id']}: {x['note']}" for x in failed]}


def apply(conn, incident_id: str, action: dict) -> tuple[dict, dict]:
    """Approve the action by policy if it qualifies. Returns (action, evaluation)."""
    ev = evaluate(conn, incident_id, action)
    if not ev["eligible"]:
        return action, ev
    note = "Approved by policy under tiered autonomy. " + " ".join(f"{x['id']} pass." for x in ev["conditions"])
    approved = response.approve(conn, incident_id, action["id"], POLICY_ACTOR, note, system=True)
    audit.record(conn, incident_id, POLICY_ACTOR, "action_auto_approved",
                 {"action_id": action["id"], "template": action["template"], "target": action["target"], "tier": ev["tier"],
                  "conditions": [{"id": x["id"], "result": x["result"]} for x in ev["conditions"]]})
    return approved, ev

"""Replay / Decision Time Machine.

Rebuilds, from the audit ledger and the stored reasoning versions only, what was known at the
moment each response decision was made, then compares it with what is known now.
Nothing is recomputed from current data: the snapshots are what was stored then.
"""
import json

from .. import audit

DECISIONS = {"action_proposed", "action_approved", "action_rejected", "action_executed",
             "action_verified", "action_rolled_back", "action_execution_refused"}


def _version_payloads(conn, incident_id: str) -> dict[int, dict]:
    out = {}
    for r in conn.execute("SELECT version, created_at, payload FROM reasoning_runs WHERE incident_id = ? "
                          "ORDER BY version", (incident_id,)):
        out[r["version"]] = {"created_at": r["created_at"], "payload": json.loads(r["payload"])}
    return out


def _brief(version: int, run: dict) -> dict:
    p = run["payload"]
    return {"version": version, "hypotheses": {h["id"]: h["status"] for h in p["hypotheses"]},
            "blocking_challenges": p["review"]["blocking"],
            "critical_gaps": [g["gap"] for g in p["evidence_debt"] if g["impact"] == "Critical"],
            "contradictions": len(p["contradictions"])}


def build(conn, incident_id: str) -> dict:
    events = audit.list_events(conn, incident_id)
    runs = _version_payloads(conn, incident_id)
    latest_v = max(runs) if runs else None
    now = _brief(latest_v, runs[latest_v]) if latest_v else None

    evidence = analysed = 0
    version: int | None = None
    steps, decisions = [], []
    for e in events:
        t, d = e["event_type"], e["detail"]
        if t == "evidence_accepted":
            evidence += 1
        elif t == "analysis_completed":
            analysed += 1
        elif t == "reasoning_completed":
            version = d.get("version")
        step = {"seq": e["seq"], "ts": e["ts"], "actor": e["actor"], "event": t, "detail": d, "hash": e["hash"][:12],
                "decision": t in DECISIONS}
        if t in DECISIONS:
            known = _brief(version, runs[version]) if version in runs else None
            snap = {"evidence_items": evidence, "analysis_runs": analysed, "reasoning": known}
            step["known_then"] = snap
            hindsight = None
            if known and now and version != latest_v:
                changed = {k: [known["hypotheses"][k], now["hypotheses"][k]] for k in known["hypotheses"]
                           if known["hypotheses"][k] != now["hypotheses"].get(k)}
                hindsight = {"newer_versions": latest_v - version, "hypotheses_changed": changed,
                             "blocking_now": now["blocking_challenges"]}
            step["hindsight"] = hindsight
            decisions.append({"seq": e["seq"], "event": t, "action_id": d.get("action_id"),
                              "known_then": snap, "hindsight": hindsight})
        steps.append(step)
    return {"steps": steps, "decisions": decisions, "reasoning_now": now,
            "note": "Snapshots are the reasoning versions stored when each decision was made. They are not recomputed."}

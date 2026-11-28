"""Per-incident hash-chained audit ledger.

Each event stores prev_hash and hash, where
    hash = SHA256(prev_hash || canonical_json({seq, ts, actor, event_type, detail}))
and the first prev_hash is 64 zeros. Editing or deleting any stored event breaks
the chain from that point, which verify_chain() reports.

This makes edits detectable. It is not an independently protected immutable log:
someone with write access to the database could recompute the whole chain.
"""
import hashlib
import json
import sqlite3

from .db import now_iso

GENESIS = "0" * 64


def _canonical(seq: int, ts: str, actor: str, event_type: str, detail: dict) -> str:
    return json.dumps(
        {"seq": seq, "ts": ts, "actor": actor, "event_type": event_type, "detail": detail},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )


def compute_hash(prev_hash: str, seq: int, ts: str, actor: str, event_type: str, detail: dict) -> str:
    payload = prev_hash + _canonical(seq, ts, actor, event_type, detail)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def record(conn: sqlite3.Connection, incident_id: str, actor: str, event_type: str, detail: dict) -> dict:
    from .security.context import effective_actor
    actor = effective_actor(actor)
    """Append one event to the incident's chain. Call inside the caller's transaction."""
    row = conn.execute(
        "SELECT seq, hash FROM audit_events WHERE incident_id = ? ORDER BY seq DESC LIMIT 1",
        (incident_id,),
    ).fetchone()
    seq = (row["seq"] + 1) if row else 1
    prev_hash = row["hash"] if row else GENESIS
    ts = now_iso()
    h = compute_hash(prev_hash, seq, ts, actor, event_type, detail)
    conn.execute(
        "INSERT INTO audit_events (incident_id, seq, ts, actor, event_type, detail, prev_hash, hash) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (incident_id, seq, ts, actor, event_type, json.dumps(detail, sort_keys=True), prev_hash, h),
    )
    return {"seq": seq, "ts": ts, "hash": h}


def list_events(conn: sqlite3.Connection, incident_id: str) -> list[dict]:
    rows = conn.execute(
        "SELECT seq, ts, actor, event_type, detail, prev_hash, hash FROM audit_events "
        "WHERE incident_id = ? ORDER BY seq",
        (incident_id,),
    ).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["detail"] = json.loads(d["detail"])
        out.append(d)
    return out


def verify_chain(conn: sqlite3.Connection, incident_id: str) -> dict:
    """Recompute the chain. Returns {valid, events, first_broken_seq, reason}."""
    events = list_events(conn, incident_id)
    prev = GENESIS
    for i, e in enumerate(events, start=1):
        if e["seq"] != i:
            return {"valid": False, "events": len(events), "first_broken_seq": i,
                    "reason": "sequence gap or reorder"}
        if e["prev_hash"] != prev:
            return {"valid": False, "events": len(events), "first_broken_seq": e["seq"],
                    "reason": "previous hash does not match"}
        expected = compute_hash(prev, e["seq"], e["ts"], e["actor"], e["event_type"], e["detail"])
        if expected != e["hash"]:
            return {"valid": False, "events": len(events), "first_broken_seq": e["seq"],
                    "reason": "event content does not match its hash"}
        prev = e["hash"]
    return {"valid": True, "events": len(events), "first_broken_seq": None, "reason": None}

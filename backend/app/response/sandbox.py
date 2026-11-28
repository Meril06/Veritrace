"""Sandbox: a simulated environment held in the database.

Executing an action adds a row here and nothing else. No firewall, account, device or
file outside VERITRACE is ever touched. Verification reads this state back.
"""
import sqlite3

from ..db import now_iso


def apply(conn: sqlite3.Connection, incident_id: str, action_id: str, kind: str, value: str) -> None:
    conn.execute("INSERT INTO sandbox_state (incident_id, action_id, kind, value, applied_at, removed_at) "
                 "VALUES (?, ?, ?, ?, ?, NULL)", (incident_id, action_id, kind, value, now_iso()))


def remove(conn: sqlite3.Connection, incident_id: str, action_id: str) -> int:
    cur = conn.execute("UPDATE sandbox_state SET removed_at = ? WHERE incident_id = ? AND action_id = ? "
                       "AND removed_at IS NULL", (now_iso(), incident_id, action_id))
    return cur.rowcount


def is_active(conn: sqlite3.Connection, incident_id: str, action_id: str, kind: str, value: str) -> bool:
    return conn.execute("SELECT 1 FROM sandbox_state WHERE incident_id = ? AND action_id = ? AND kind = ? "
                        "AND value = ? AND removed_at IS NULL", (incident_id, action_id, kind, value)).fetchone() is not None


def state(conn: sqlite3.Connection, incident_id: str) -> list[dict]:
    return [dict(r) for r in conn.execute(
        "SELECT action_id, kind, value, applied_at, removed_at FROM sandbox_state WHERE incident_id = ? "
        "ORDER BY rowid", (incident_id,))]

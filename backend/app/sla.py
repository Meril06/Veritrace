"""Service-level timers. The clock runs while the firm works and while the firm's own approvers decide. It stops while
the firm is waiting for the customer (missing evidence), because that wait is not the firm's to control.

Two targets, set by an administrator (defaults below):
  first response   time from request to the first finished task
  report           firm time from request to the first report, excluding customer waiting
"""
from datetime import datetime, timezone

DEFAULTS = {"first_response_s": 300, "report_s": 14400}
KEYS = {"first_response_s": "sla_first_response_s", "report_s": "sla_report_s"}
FMT = "%Y-%m-%dT%H:%M:%SZ"
BUCKET = {"awaiting_evidence": "customer", "awaiting_approval": "approver"}


def _t(ts: str) -> datetime:
    return datetime.strptime(ts, FMT).replace(tzinfo=timezone.utc)


def targets(conn) -> dict:
    out = dict(DEFAULTS)
    for name, key in KEYS.items():
        r = conn.execute("SELECT value FROM firm_settings WHERE key = ?", (key,)).fetchone()
        if r:
            try:
                out[name] = max(1, int(r["value"]))
            except ValueError:
                pass
    return out


def set_targets(conn, first_response_s: int, report_s: int, actor: str) -> dict:
    from .db import now_iso
    for name, v in (("first_response_s", first_response_s), ("report_s", report_s)):
        conn.execute("INSERT INTO firm_settings (key, value, updated_at, updated_by) VALUES (?, ?, ?, ?) "
                     "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at, updated_by = excluded.updated_by",
                     (KEYS[name], str(int(v)), now_iso(), actor))
    return targets(conn)


def compute(svc: dict, events: list[dict], tgt: dict, now: datetime | None = None) -> dict:
    """svc needs created_at and status; events are the service events in order."""
    now = now or datetime.now(timezone.utc)
    t0 = _t(svc["created_at"])
    report_ts = next((_t(e["ts"]) for e in events if e["event"] == "report_generated"), None)
    first_ts = next((_t(e["ts"]) for e in events if e["event"] == "task_finished"), None)
    end = report_ts or now
    waits = {"customer": 0.0, "approver": 0.0}
    cur, start = "received", t0
    for e in events:
        if e["event"] != "status_changed":
            continue
        ts = _t(e["ts"])
        if ts > end:
            break
        if cur in BUCKET:
            waits[BUCKET[cur]] += (ts - start).total_seconds()
        cur, start = e["detail"].get("to_status", cur), ts
    if cur in BUCKET:
        waits[BUCKET[cur]] += max(0.0, (end - start).total_seconds())
    elapsed = max(0.0, (end - t0).total_seconds())
    firm = max(0.0, elapsed - waits["customer"])
    first = max(0.0, (first_ts - t0).total_seconds()) if first_ts else None
    target = tgt["report_s"]
    if report_ts:
        state = "met" if firm <= target else "breached"
    elif svc["status"] == "awaiting_evidence":
        state = "paused"
    elif svc["status"] in ("failed",):
        state = "no_report"
    else:
        ratio = firm / target
        state = "on_track" if ratio < 0.75 else "at_risk" if ratio <= 1 else "breached"
    return {"state": state, "firm_s": round(firm), "elapsed_s": round(elapsed), "customer_wait_s": round(waits["customer"]),
            "approver_wait_s": round(waits["approver"]), "first_response_s": None if first is None else round(first),
            "first_response_met": None if first is None else first <= tgt["first_response_s"],
            "target_report_s": target, "target_first_response_s": tgt["first_response_s"],
            "report_ready": bool(report_ts), "paused": svc["status"] == "awaiting_evidence" and not report_ts}


def human(seconds: int | None) -> str:
    if seconds is None:
        return "–"
    if seconds < 90:
        return f"{seconds}s"
    if seconds < 5400:
        return f"{round(seconds / 60)} min"
    return f"{seconds / 3600:.1f} h"

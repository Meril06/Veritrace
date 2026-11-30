"""Incident lifecycle: New, Investigating, Awaiting approval, Contained, Resolved, Closed.

Moves are rules, not free choice. Containment must be backed by an executed and verified action, resolving needs a
written outcome, and reopening needs a reason. Every change is written to the audit ledger.
"""
import json

from fastapi import HTTPException

from . import audit
from .db import now_iso

STATES = ["new", "investigating", "awaiting_approval", "contained", "resolved", "closed"]
LABEL = {"new": "New", "investigating": "Investigating", "awaiting_approval": "Awaiting approval",
         "contained": "Contained", "resolved": "Resolved", "closed": "Closed"}
NEXT = {
    "new": {"investigating"},
    "investigating": {"awaiting_approval", "contained", "resolved"},
    "awaiting_approval": {"investigating", "contained", "resolved"},
    "contained": {"resolved", "investigating"},
    "resolved": {"closed", "investigating"},
    "closed": {"investigating"},
}
RESOLUTIONS = {
    "contained": "Threat contained",
    "false_positive": "False positive",
    "benign": "Benign: no threat found",
    "risk_accepted": "Unresolved risk accepted by the owner",
}


def containment_backing(conn, iid: str) -> list[dict]:
    """Actions that were executed and verified as Verified or Partially verified."""
    out = []
    for a in conn.execute("SELECT id, template, target, execution, verification FROM actions WHERE incident_id = ?", (iid,)):
        if a["execution"] and a["verification"]:
            v = json.loads(a["verification"])
            if v.get("outcome") in ("Verified", "Partially verified"):
                out.append({"id": a["id"], "template": a["template"], "target": a["target"], "outcome": v["outcome"]})
    return out


def change(conn, iid: str, to: str, actor: str, reason: str | None = None,
           resolution_type: str | None = None, resolution: str | None = None) -> dict:
    row = conn.execute("SELECT * FROM incidents WHERE id = ?", (iid,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail=f"Incident {iid} not found")
    cur = row["status"]
    if to == cur:
        return dict(row)
    if to not in NEXT.get(cur, set()):
        allowed = ", ".join(LABEL[s] for s in sorted(NEXT.get(cur, ()), key=STATES.index)) or "none"
        raise HTTPException(status_code=409, detail=f"An incident cannot move from {LABEL.get(cur, cur)} to "
                                                    f"{LABEL.get(to, to)}. Allowed next: {allowed}.")
    reason = (reason or "").strip()
    sets: dict = {"status": to, "updated_at": now_iso()}
    detail: dict = {"from": cur, "to": to}
    if to == "investigating" and cur in ("resolved", "closed", "contained"):
        if len(reason) < 10:
            raise HTTPException(status_code=422, detail="Reopening needs a reason of at least 10 characters.")
        sets.update(resolution_type=None, resolution=None, resolved_at=None, false_positive=0)
        detail["reason"] = reason
    if to == "contained":
        backing = containment_backing(conn, iid)
        if not backing:
            raise HTTPException(status_code=409, detail="Containment needs at least one action that was executed and "
                                                        "verified as Verified or Partially verified.")
        detail["backed_by"] = [b["id"] for b in backing]
    if to == "resolved":
        if resolution_type not in RESOLUTIONS:
            raise HTTPException(status_code=422, detail="Choose how it was resolved: " + ", ".join(RESOLUTIONS))
        if len((resolution or "").strip()) < 20:
            raise HTTPException(status_code=422, detail="Write the resolution in at least 20 characters.")
        if resolution_type == "contained" and not containment_backing(conn, iid):
            raise HTTPException(status_code=409, detail="'Threat contained' needs an executed and verified action. "
                                                        "Choose another outcome or complete verification first.")
        sets.update(resolution_type=resolution_type, resolution=resolution.strip(), resolved_at=now_iso(),
                    false_positive=1 if resolution_type == "false_positive" else 0)
        detail.update(resolution_type=resolution_type, resolution=resolution.strip())
    if to == "closed" and row["resolution_type"] is None:
        raise HTTPException(status_code=409, detail="Only a resolved incident can be closed.")
    conn.execute("UPDATE incidents SET " + ", ".join(f"{k} = ?" for k in sets) + " WHERE id = ?", (*sets.values(), iid))  # nosec B608 - column names are fixed in code; values are bound parameters
    audit.record(conn, iid, actor, "status_changed", detail)
    return dict(conn.execute("SELECT * FROM incidents WHERE id = ?", (iid,)).fetchone())


def auto(conn, iid: str, to: str, why: str) -> None:
    """Moves made by the service run. Never overrides contained, resolved or closed, and never skips a rule."""
    row = conn.execute("SELECT status FROM incidents WHERE id = ?", (iid,)).fetchone()
    if not row or row["status"] in ("contained", "resolved", "closed") or row["status"] == to:
        return
    if to in NEXT.get(row["status"], set()):
        conn.execute("UPDATE incidents SET status = ?, updated_at = ? WHERE id = ?", (to, now_iso(), iid))
        audit.record(conn, iid, "service-manager", "status_changed", {"from": row["status"], "to": to, "reason": why})
    elif row["status"] == "new":
        auto(conn, iid, "investigating", why)
        auto(conn, iid, to, why)

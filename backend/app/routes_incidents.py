"""Incident endpoints, dashboard stats and recent activity."""
import json
import re
from typing import Literal, Optional

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from . import audit, lifecycle
from .db import now_iso, session

router = APIRouter(prefix="/api")

Category = Literal["phishing", "malware", "network", "account", "data", "other"]
Severity = Literal["low", "medium", "high", "critical"]
Status = Literal["new", "investigating", "awaiting_approval", "contained", "resolved", "closed"]


class IncidentIn(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=5000)
    category: Category = "other"
    severity: Severity = "medium"
    incident_date: Optional[str] = Field(default=None, max_length=40)
    affected: str = Field(default="", max_length=200)


class StatusIn(BaseModel):
    status: Status
    actor: str = Field(default="analyst", min_length=1, max_length=60)
    reason: Optional[str] = Field(default=None, max_length=1000)
    resolution_type: Optional[str] = Field(default=None, max_length=30)
    resolution: Optional[str] = Field(default=None, max_length=3000)


class AssignIn(BaseModel):
    assignee: Optional[str] = Field(default=None, max_length=60)
    actor: str = Field(default="analyst", min_length=1, max_length=60)


class NoteIn(BaseModel):
    text: str = Field(min_length=3, max_length=3000)
    author: str = Field(default="analyst", min_length=1, max_length=60)


def get_incident_or_404(conn, incident_id: str):
    row = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found")
    return row


@router.post("/incidents", status_code=201)
def create_incident(body: IncidentIn):
    with session() as conn:
        n = conn.execute("SELECT COUNT(*) AS n FROM incidents").fetchone()["n"]
        incident_id = f"INC-{n + 1:03d}"
        ts = now_iso()
        conn.execute(
            "INSERT INTO incidents (id, title, description, category, severity, incident_date, affected, "
            "status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, 'new', ?, ?)",
            (incident_id, body.title.strip(), body.description.strip(), body.category, body.severity,
             body.incident_date, body.affected.strip(), ts, ts),
        )
        audit.record(conn, incident_id, "analyst", "incident_created",
                     {"title": body.title.strip(), "category": body.category, "severity": body.severity})
        return dict(get_incident_or_404(conn, incident_id))


@router.get("/incidents")
def list_incidents():
    with session() as conn:
        rows = conn.execute(
            "SELECT i.*, "
            "(SELECT COUNT(*) FROM evidence e WHERE e.incident_id = i.id) AS evidence_count, "
            "(SELECT COUNT(*) FROM quarantine q WHERE q.incident_id = i.id) AS quarantine_count "
            "FROM incidents i ORDER BY i.created_at DESC, i.id DESC"
        ).fetchall()
        return [dict(r) for r in rows]


@router.get("/incidents/{incident_id}")
def get_incident(incident_id: str):
    with session() as conn:
        row = get_incident_or_404(conn, incident_id)
        out = dict(row)
        out["evidence_count"] = conn.execute(
            "SELECT COUNT(*) AS n FROM evidence WHERE incident_id = ?", (incident_id,)).fetchone()["n"]
        out["quarantine_count"] = conn.execute(
            "SELECT COUNT(*) AS n FROM quarantine WHERE incident_id = ?", (incident_id,)).fetchone()["n"]
        return out


@router.patch("/incidents/{incident_id}/status")
def set_status(incident_id: str, body: StatusIn):
    with session() as conn:
        return lifecycle.change(conn, incident_id, body.status, body.actor.strip(), body.reason,
                                body.resolution_type, body.resolution)


@router.get("/incidents/{incident_id}/lifecycle")
def get_lifecycle(incident_id: str):
    with session() as conn:
        row = get_incident_or_404(conn, incident_id)
        cur = row["status"]
        return {"states": [{"id": s, "label": lifecycle.LABEL[s]} for s in lifecycle.STATES], "current": cur,
                "next": sorted(lifecycle.NEXT.get(cur, ()), key=lifecycle.STATES.index),
                "resolutions": [{"id": k, "label": v} for k, v in lifecycle.RESOLUTIONS.items()],
                "containment_backing": lifecycle.containment_backing(conn, incident_id),
                "assignee": row["assignee"], "resolution_type": row["resolution_type"], "resolution": row["resolution"],
                "resolved_at": row["resolved_at"], "false_positive": bool(row["false_positive"])}


@router.patch("/incidents/{incident_id}/assignee")
def set_assignee(incident_id: str, body: AssignIn):
    with session() as conn:
        row = get_incident_or_404(conn, incident_id)
        who = (body.assignee or "").strip() or None
        if who == row["assignee"]:
            return dict(row)
        conn.execute("UPDATE incidents SET assignee = ?, updated_at = ? WHERE id = ?", (who, now_iso(), incident_id))
        audit.record(conn, incident_id, body.actor.strip(), "incident_assigned", {"from": row["assignee"], "to": who})
        return dict(get_incident_or_404(conn, incident_id))


@router.post("/incidents/{incident_id}/notes", status_code=201)
def add_note(incident_id: str, body: NoteIn):
    with session() as conn:
        get_incident_or_404(conn, incident_id)
        text = body.text.strip()
        if len(text) < 3:
            raise HTTPException(status_code=422, detail="A note needs at least 3 characters.")
        cur = conn.execute("INSERT INTO incident_notes (incident_id, author, text, created_at) VALUES (?, ?, ?, ?)",
                           (incident_id, body.author.strip(), text, now_iso()))
        audit.record(conn, incident_id, body.author.strip(), "note_added", {"note_id": cur.lastrowid, "text": text})
        return {"id": cur.lastrowid, "author": body.author.strip(), "text": text}


@router.get("/incidents/{incident_id}/notes")
def list_notes(incident_id: str):
    with session() as conn:
        get_incident_or_404(conn, incident_id)
        return [dict(r) for r in conn.execute(
            "SELECT id, author, text, created_at FROM incident_notes WHERE incident_id = ? ORDER BY id DESC", (incident_id,))]


TIMELINE_TEXT = {
    "incident_created": "Incident created",
    "evidence_uploaded": "Evidence added",
    "status_changed": "Status changed",
    "incident_assigned": "Assignment changed",
    "note_added": "Note added",
    "action_proposed": "Response action proposed",
    "action_approved": "Response action approved",
    "action_rejected": "Response action rejected",
    "action_executed": "Response action executed in the sandbox",
    "action_verified": "Response action verified",
}


@router.get("/incidents/{incident_id}/timeline")
def timeline(incident_id: str):
    """The audit ledger in plain words, newest first. Each entry keeps its sequence number so it can be checked."""
    with session() as conn:
        get_incident_or_404(conn, incident_id)
        out = []
        for e in audit.list_events(conn, incident_id):
            d = e["detail"]
            extra = ""
            if e["event_type"] == "status_changed":
                extra = f": {lifecycle.LABEL.get(d.get('from'), d.get('from'))} to {lifecycle.LABEL.get(d.get('to'), d.get('to'))}"
            elif e["event_type"] == "incident_assigned":
                extra = f": {d.get('from') or 'nobody'} to {d.get('to') or 'nobody'}"
            elif e["event_type"] == "note_added":
                extra = f": {d.get('text', '')[:140]}"
            out.append({"seq": e["seq"], "ts": e["ts"], "actor": e["actor"], "event_type": e["event_type"],
                        "text": TIMELINE_TEXT.get(e["event_type"], e["event_type"].replace("_", " ").capitalize()) + extra})
        return list(reversed(out))


PRIVATE = re.compile(r"^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.)")
NOT_LINKING = {"example.test", "example.com", "localhost"}


@router.get("/incidents/{incident_id}/related")
def related(incident_id: str):
    """Other incidents that share an indicator with this one. A link is only a shared value, not proof of one campaign."""
    with session() as conn:
        get_incident_or_404(conn, incident_id)
        mine: dict[tuple, list[str]] = {}
        for o in conn.execute("SELECT kind, value, evidence_id FROM observations WHERE incident_id = ?", (incident_id,)):
            if o["kind"] in ("domain", "ip", "email", "hash", "sha256", "url"):
                v = o["value"].lower()
                if o["kind"] == "ip" and PRIVATE.match(v):
                    continue
                if o["kind"] == "domain" and (v in NOT_LINKING or v.endswith(".example.test")):
                    continue
                if o["kind"] == "email" and v.split("@")[-1] in NOT_LINKING:
                    continue
                mine.setdefault((o["kind"], v), []).append(o["evidence_id"])
        found: dict[str, dict] = {}
        for (kind, value), evs in mine.items():
            for r in conn.execute(
                    "SELECT o.incident_id, o.evidence_id, i.title, i.status, i.severity FROM observations o "
                    "JOIN incidents i ON i.id = o.incident_id WHERE o.incident_id != ? AND o.kind = ? AND lower(o.value) = ?",
                    (incident_id, kind, value)):
                inc = found.setdefault(r["incident_id"], {"incident_id": r["incident_id"], "title": r["title"],
                                                          "status": r["status"], "severity": r["severity"], "shared": []})
                s = next((x for x in inc["shared"] if x["kind"] == kind and x["value"] == value), None)
                if not s:
                    s = {"kind": kind, "value": value, "evidence_here": sorted(set(evs)), "evidence_there": []}
                    inc["shared"].append(s)
                if r["evidence_id"] not in s["evidence_there"]:
                    s["evidence_there"].append(r["evidence_id"])
        return sorted(found.values(), key=lambda x: -len(x["shared"]))


def _qa_blocking(conn) -> int:
    """Blocking issues in the latest quality review of each incident."""
    total = 0
    for r in conn.execute("SELECT issues FROM review_runs r WHERE run_no = (SELECT MAX(run_no) FROM review_runs "
                          "WHERE incident_id = r.incident_id)"):
        total += sum(1 for i in json.loads(r["issues"]) if i["level"] == "blocking")
    return total


@router.get("/stats")
def stats():
    with session() as conn:
        one = lambda sql: conn.execute(sql).fetchone()["n"]  # noqa: E731
        return {
            "incidents_total": one("SELECT COUNT(*) AS n FROM incidents"),
            "incidents_open": one("SELECT COUNT(*) AS n FROM incidents WHERE status NOT IN ('resolved', 'closed')"),
            "evidence_total": one("SELECT COUNT(*) AS n FROM evidence"),
            "quarantined_total": one("SELECT COUNT(*) AS n FROM quarantine"),
            "findings_total": one("SELECT COUNT(*) AS n FROM findings"),
            "pending_approvals": one("SELECT COUNT(*) AS n FROM actions WHERE status = 'pending_approval'"),
            "services_active": one("SELECT COUNT(*) AS n FROM services WHERE status NOT IN ('completed', "
                                   "'completed_with_unresolved_risks', 'partially_completed', 'failed')"),
            "services_completed": one("SELECT COUNT(*) AS n FROM services WHERE status IN ('completed', "
                                      "'completed_with_unresolved_risks', 'partially_completed')"),
            "services_awaiting_evidence": one("SELECT COUNT(*) AS n FROM services WHERE status = 'awaiting_evidence'"),
            "services_awaiting_approval": one("SELECT COUNT(*) AS n FROM services WHERE status = 'awaiting_approval'"),
            "qa_issues": _qa_blocking(conn),
            "unresolved_findings": one("SELECT COUNT(*) AS n FROM findings f JOIN incidents i ON i.id = f.incident_id "
                                       "WHERE i.status NOT IN ('resolved', 'closed') AND f.severity IN ('medium', 'high')"),
            "integrity_alerts": one("SELECT COUNT(*) AS n FROM evidence WHERE integrity_status IN "
                                    "('tampered', 'missing')"),
        }


@router.get("/activity")
def activity(limit: int = 15):
    limit = max(1, min(limit, 100))
    with session() as conn:
        rows = conn.execute(
            "SELECT incident_id, seq, ts, actor, event_type, detail FROM audit_events "
            "ORDER BY ts DESC, incident_id DESC, seq DESC LIMIT ?", (limit,)
        ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["detail"] = json.loads(d["detail"])
            out.append(d)
        return out


@router.get("/dashboard")
def dashboard():
    """Everything on the dashboard in one read. Scores come from stored reasoning runs, not from new calculations."""
    with session() as conn:
        incs = [dict(r) for r in conn.execute("SELECT * FROM incidents ORDER BY created_at DESC, id DESC")]
        latest: dict[str, dict] = {}
        trend = []
        for r in conn.execute("SELECT incident_id, version, created_at, payload FROM reasoning_runs ORDER BY created_at, version"):
            a = (json.loads(r["payload"]).get("assessment")) or None
            if a:
                trend.append({"incident_id": r["incident_id"], "ts": r["created_at"], "score": a["score"], "severity": a["severity"]})
                latest[r["incident_id"]] = a
        by_status = {s: 0 for s in lifecycle.STATES}
        for i in incs:
            by_status[i["status"]] = by_status.get(i["status"], 0) + 1
        sev = {"Low": 0, "Medium": 0, "High": 0, "Critical": 0, "Not assessed": 0}
        for i in incs:
            a = latest.get(i["id"])
            sev[a["severity"] if a else "Not assessed"] += 1
        queue = [{"id": i["id"], "title": i["title"], "status": i["status"], "assignee": i["assignee"],
                  "updated_at": i["updated_at"], "score": latest[i["id"]]["score"] if i["id"] in latest else None,
                  "severity": latest[i["id"]]["severity"] if i["id"] in latest else None,
                  "confidence": latest[i["id"]]["confidence"] if i["id"] in latest else None}
                 for i in incs if i["status"] not in ("resolved", "closed")]
        queue.sort(key=lambda q: (-(q["score"] if q["score"] is not None else -1), q["updated_at"]))
        pending = [dict(r) for r in conn.execute(
            "SELECT id, incident_id, template, target, proposed_by, proposed_at FROM actions WHERE status = 'pending_approval' "
            "ORDER BY proposed_at DESC LIMIT 12")]
        runs = conn.execute("SELECT COUNT(*) AS n FROM service_events").fetchone()["n"]
        svc = {r["status"]: r["n"] for r in conn.execute("SELECT status, COUNT(*) AS n FROM services GROUP BY status")}
        from .analysis.file_analyzer import yara_status
        try:
            import reportlab  # noqa: F401
            pdf = True
        except ImportError:
            pdf = False
        return {
            "by_status": by_status, "severity": sev, "queue": queue[:12], "queue_total": len(queue),
            "risk_trend": trend[-40:], "pending_actions": pending,
            "activity": {"service_events": runs, "services_by_status": svc},
            "recent": [{"id": i["id"], "title": i["title"], "status": i["status"], "created_at": i["created_at"]} for i in incs[:6]],
            "false_positives": sum(1 for i in incs if i["false_positive"]),
            "system": [
                {"name": "Workflow stages (8 named agents)", "state": "Available", "note": "Backend modules driven by one state machine."},
                {"name": "Response sandbox", "state": "Available", "note": "Simulated actions only; nothing touches a real system."},
                {"name": "YARA rules", "state": "Active" if yara_status().get("available") else "Not installed", "note": "Built-in string rules always run."},
                {"name": "PDF reports", "state": "Available" if pdf else "Unavailable", "note": "Needs the reportlab package."},
                {"name": "Reputation or threat feed", "state": "Not connected", "note": "No live lookup is made."},
                {"name": "Language model", "state": "Not used", "note": "Reasoning is rule-based."},
            ],
        }

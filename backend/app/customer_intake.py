"""Customer intake: a request arrives from a public link, waits in an inbox, and becomes a service only when a
person at the firm accepts it. Nothing from the public form is analysed or run before that."""
import secrets
from datetime import datetime, timezone

from .service import manager

KINDS = ("phishing", "signin", "script", "unsure")
MAX_PENDING = 200


class IntakeError(Exception):
    def __init__(self, msg: str, status: int = 400):
        super().__init__(msg)
        self.status = status


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def submit(conn, label: str, name: str, contact: str, kind: str, message: str) -> dict:
    if kind not in KINDS:
        raise IntakeError("Pick one of the listed kinds.")
    pending = conn.execute("SELECT COUNT(*) FROM intake_requests WHERE status = 'received'").fetchone()[0]
    if pending >= MAX_PENDING:
        raise IntakeError("The inbox is full right now. Please try again later.", 503)
    n = conn.execute("SELECT COUNT(*) FROM intake_requests").fetchone()[0] + 1
    rid, receipt = f"REQ-{n:04d}", "RCPT-" + secrets.token_hex(8)
    conn.execute("INSERT INTO intake_requests (id, receipt, ts, link_label, name, contact, kind, message) VALUES (?,?,?,?,?,?,?,?)",
                 (rid, receipt, _now(), label, name, contact, kind, message))
    conn.commit()
    return {"receipt": receipt}


def public_status(conn, receipt: str) -> dict | None:
    """Only a short status. No ids, no findings, no evidence."""
    r = conn.execute("SELECT status, service_id FROM intake_requests WHERE receipt = ?", (receipt,)).fetchone()
    if not r:
        return None
    if r["status"] == "received":
        return {"stage": "received", "text": "Received. A person at the firm will look at it and decide whether to accept it."}
    if r["status"] == "declined":
        return {"stage": "declined", "text": "The firm could not take this request. They will contact you at the address you gave."}
    s = conn.execute("SELECT status FROM services WHERE id = ?", (r["service_id"],)).fetchone()
    st = s["status"] if s else "unknown"
    if st.startswith("completed"):
        return {"stage": "done", "text": "Finished. The firm will send you the report."}
    if st == "awaiting_approval":
        return {"stage": "waiting_on_firm", "text": "Accepted. Waiting for a person at the firm to approve the proposed actions."}
    if st == "awaiting_evidence":
        return {"stage": "needs_evidence", "text": "Accepted. The firm needs more evidence and will contact you."}
    return {"stage": "working", "text": "Accepted and being worked on."}


def auto_alert(conn, label: str, incident_id: str, message: str) -> None:
    """A feed found something. It only adds a request to the inbox; a person decides whether work starts."""
    n = conn.execute("SELECT COUNT(*) FROM intake_requests").fetchone()[0] + 1
    conn.execute("INSERT INTO intake_requests (id, receipt, ts, link_label, name, contact, kind, message, incident_id) VALUES (?,?,?,?,?,?,?,?,?)",
                 (f"REQ-{n:04d}", "RCPT-" + secrets.token_hex(8), _now(), f"feed: {label}"[:80], "Live feed", "automatic", "signin", message[:2000], incident_id))
    conn.commit()


def inbox(conn) -> list[dict]:
    return [dict(r) | {"receipt": None} for r in conn.execute("SELECT * FROM intake_requests ORDER BY rowid DESC LIMIT 300")]


def _get(conn, rid: str):
    r = conn.execute("SELECT * FROM intake_requests WHERE id = ?", (rid,)).fetchone()
    if not r:
        raise IntakeError("No such request.", 404)
    if r["status"] != "received":
        raise IntakeError("This request was already decided.", 409)
    return r


def accept(conn, rid: str, service_type: str, actor: str) -> dict:
    r = _get(conn, rid)
    service_type = {"script": "file_triage"}.get(service_type, service_type)  # a script is handled by file triage
    if service_type not in ("phishing", "signin", "file_triage"):
        raise IntakeError("Choose phishing, signin or file triage (script).")
    try:
        svc = manager.create(conn, service_type, r["name"], r["message"], r["incident_id"])
    except manager.ServiceError as e:
        raise IntakeError(str(e), e.status)
    conn.execute("UPDATE intake_requests SET status='accepted', service_id=?, decided_by=?, decided_at=? WHERE id=?",
                 (svc["id"], actor, _now(), rid))
    conn.commit()
    return {"request": rid, "service_id": svc["id"]}


def decline(conn, rid: str, reason: str, actor: str) -> dict:
    _get(conn, rid)
    conn.execute("UPDATE intake_requests SET status='declined', decline_reason=?, decided_by=?, decided_at=? WHERE id=?",
                 (reason, actor, _now(), rid))
    conn.commit()
    return {"request": rid, "status": "declined"}

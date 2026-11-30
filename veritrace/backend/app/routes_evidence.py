"""Evidence upload, listing, integrity re-check and the audit ledger views."""
from typing import List

from fastapi import APIRouter, File, UploadFile

from . import audit, config, intake
from .db import session
from .routes_incidents import get_incident_or_404

router = APIRouter(prefix="/api/incidents/{incident_id}")


@router.post("/evidence")
async def upload_evidence(incident_id: str, files: List[UploadFile] = File(...)):
    # Read the bytes first (async), then do all database work in one transaction.
    payloads = []
    for f in files:
        # Read one byte past the limit so oversize files are detected without loading them whole.
        data = await f.read(config.MAX_UPLOAD_BYTES + 1)
        payloads.append((f.filename or "", data))

    results = []
    with session() as conn:
        get_incident_or_404(conn, incident_id)
        for name, data in payloads:
            results.append(intake.process_upload(conn, incident_id, name, data))
    return {"results": results}


@router.get("/evidence")
def list_evidence(incident_id: str):
    with session() as conn:
        get_incident_or_404(conn, incident_id)
        rows = conn.execute(
            "SELECT id, source_type, filename, sha256, size_bytes, mime_guess, received_at, "
            "analysis_status, trust_status, provenance, integrity_status, integrity_checked_at FROM evidence WHERE incident_id = ? ORDER BY id",
            (incident_id,),
        ).fetchall()
        return [dict(r) for r in rows]


LIFECYCLE = {"pending": "analysis_pending", "analyzed": "analyzed", "failed": "analysis_failed"}
INTEGRITY_LABEL = {"verified": "Verified", "tampered": "Tampered", "missing": "Missing",
                   "pending": "Pending verification", "quarantined": "Quarantined"}


@router.get("/evidence/manifest")
def evidence_manifest(incident_id: str):
    """One list of everything received. Integrity (are the bytes unchanged?) is kept apart from
    the lifecycle (how far has it got?) and from any investigation verdict."""
    with session() as conn:
        get_incident_or_404(conn, incident_id)
        items = []
        for r in conn.execute("SELECT * FROM evidence WHERE incident_id = ? ORDER BY id", (incident_id,)):
            items.append({
                "id": r["id"], "filename": r["filename"], "source_type": r["source_type"], "sha256": r["sha256"],
                "size_bytes": r["size_bytes"], "received_at": r["received_at"], "provenance": r["provenance"],
                "trust_status": r["trust_status"], "lifecycle": LIFECYCLE.get(r["analysis_status"], r["analysis_status"]),
                "integrity": r["integrity_status"], "integrity_label": INTEGRITY_LABEL[r["integrity_status"]],
                "integrity_checked_at": r["integrity_checked_at"], "reason": None})
        for q in conn.execute("SELECT * FROM quarantine WHERE incident_id = ? ORDER BY id", (incident_id,)):
            items.append({
                "id": f"Q-{q['id']:03d}", "filename": q["original_name"], "source_type": "unaccepted",
                "sha256": q["sha256"], "size_bytes": q["size_bytes"], "received_at": q["received_at"],
                "provenance": "user_upload", "trust_status": "untrusted", "lifecycle": "quarantined",
                "integrity": "quarantined", "integrity_label": "Quarantined", "integrity_checked_at": None,
                "reason": q["reason"]})
        counts = {}
        for it in items:
            counts[it["integrity"]] = counts.get(it["integrity"], 0) + 1
        return {"items": items, "integrity_counts": counts,
                "note": "Integrity compares stored bytes with the hash taken at intake. It does not say the "
                        "content is genuine or malicious."}


@router.get("/quarantine")
def list_quarantine(incident_id: str):
    with session() as conn:
        get_incident_or_404(conn, incident_id)
        rows = conn.execute(
            "SELECT original_name, sha256, size_bytes, reason, received_at FROM quarantine "
            "WHERE incident_id = ? ORDER BY id", (incident_id,)
        ).fetchall()
        return [dict(r) for r in rows]


@router.post("/evidence/verify")
def verify_evidence(incident_id: str):
    """Re-hash every stored evidence file and compare with the recorded SHA-256."""
    with session() as conn:
        get_incident_or_404(conn, incident_id)
        rows = conn.execute(
            "SELECT * FROM evidence WHERE incident_id = ? ORDER BY id", (incident_id,)
        ).fetchall()
        checks = [intake.record_integrity(conn, incident_id, r) for r in rows]
        bad = [c["evidence_id"] for c in checks if c["status"] != "match"]
        audit.record(conn, incident_id, "analyst", "evidence_integrity_checked",
                     {"checked": len(checks), "failed": bad})
        return {"checked": len(checks), "failed": bad, "results": checks}


@router.get("/audit")
def get_audit(incident_id: str):
    with session() as conn:
        get_incident_or_404(conn, incident_id)
        return audit.list_events(conn, incident_id)


@router.get("/audit/verify")
def verify_audit(incident_id: str):
    with session() as conn:
        get_incident_or_404(conn, incident_id)
        return audit.verify_chain(conn, incident_id)

"""Secure evidence intake.

Uploaded bytes are never executed, imported or parsed by anything beyond a plain
text/JSON reader. Files that fail a check are quarantined (stored apart, never
analysed) rather than silently dropped, so the decision is visible and audited.
"""
import hashlib
import json
import os
import re
import sqlite3
from pathlib import Path

from . import audit, config
from .db import now_iso

# Leading bytes of common executable / archive / document containers.
BINARY_SIGNATURES = {
    b"MZ": "Windows executable (MZ header)",
    b"\x7fELF": "ELF executable",
    b"\xcf\xfa\xed\xfe": "Mach-O executable",
    b"\xce\xfa\xed\xfe": "Mach-O executable",
    b"\xca\xfe\xba\xbe": "Java class or Mach-O fat binary",
    b"PK\x03\x04": "ZIP-based container (zip, jar, docx, apk)",
    b"%PDF": "PDF document",
    b"\x1f\x8b": "gzip archive",
    b"Rar!": "RAR archive",
    b"7z\xbc\xaf": "7-Zip archive",
    b"\xd0\xcf\x11\xe0": "OLE2 document (legacy Office)",
}

SOURCE_TYPES = {".eml": "email", ".csv": "log", ".json": "log", ".txt": "note", **{e: "file" for e in config.SCRIPT_EXTENSIONS}}

_SAFE = re.compile(r"[^A-Za-z0-9._-]+")


def sanitize_filename(name: str) -> str:
    """Strip any path, replace unsafe characters, cap the length. Never returns an empty name."""
    base = name.replace("\\", "/").split("/")[-1].strip()
    base = _SAFE.sub("_", base).replace("_.", ".").strip("._")
    if not base:
        base = "unnamed"
    stem, dot, ext = base.rpartition(".")
    if dot and len(base) > 100:
        base = stem[: 100 - len(ext) - 1] + "." + ext
    return base[:100]


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def detect_signature(data: bytes) -> str | None:
    head = data[:8]
    for sig, label in BINARY_SIGNATURES.items():
        if head.startswith(sig):
            return label
    return None


def looks_binary(data: bytes) -> bool:
    """True if the content is not plausibly text: NUL bytes, or many control characters."""
    sample = data[:8192]
    if b"\x00" in sample:
        return True
    if not sample:
        return False
    control = sum(1 for b in sample if b < 32 and b not in (9, 10, 13))
    return control / len(sample) > 0.05


def decode_text(data: bytes) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def check_content(ext: str, data: bytes) -> str | None:
    """Return a quarantine reason, or None if the content is acceptable for its extension."""
    signature = detect_signature(data)
    if signature:
        return f"Content looks like {signature}, not a text evidence file"
    if data.startswith(b"#!") and ext not in config.SCRIPT_EXTENSIONS:
        return "Content starts with a script shebang"
    if looks_binary(data):
        return "Binary content in a text evidence type"
    if ext == ".json":
        try:
            json.loads(decode_text(data))
        except ValueError:
            return "File is not valid JSON"
    return None


def _next_evidence_id(conn: sqlite3.Connection, incident_id: str) -> str:
    row = conn.execute(
        "SELECT COUNT(*) AS n FROM evidence WHERE incident_id = ?", (incident_id,)
    ).fetchone()
    return f"EV-{row['n'] + 1:03d}"


def _write_readonly(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    os.chmod(path, 0o444)


def process_upload(
    conn: sqlite3.Connection,
    incident_id: str,
    raw_name: str,
    data: bytes,
    actor: str = "analyst",
) -> dict:
    """Validate, hash and store one upload. Returns a result dict with an 'outcome' field:
    accepted | duplicate | quarantined | rejected.
    """
    name = sanitize_filename(raw_name or "")
    ext = Path(name).suffix.lower()
    digest = sha256_hex(data)
    size = len(data)

    if size == 0:
        audit.record(conn, incident_id, actor, "evidence_rejected",
                     {"filename": name, "reason": "empty file"})
        return {"outcome": "rejected", "filename": name, "reason": "File is empty"}

    if size > config.MAX_UPLOAD_BYTES:
        mb = config.MAX_UPLOAD_BYTES // (1024 * 1024)
        audit.record(conn, incident_id, actor, "evidence_rejected",
                     {"filename": name, "size_bytes": size, "reason": f"larger than {mb} MB limit"})
        return {"outcome": "rejected", "filename": name, "reason": f"File is larger than {mb} MB"}

    reason = None
    if ext not in config.ALLOWED_EXTENSIONS:
        reason = f"Unsupported file type '{ext or 'none'}'"
    else:
        reason = check_content(ext, data)

    if reason:
        qpath = config.quarantine_dir() / incident_id / f"{digest[:16]}_{name}"
        _write_readonly(qpath, data)
        conn.execute(
            "INSERT INTO quarantine (incident_id, original_name, stored_path, sha256, size_bytes, reason, received_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (incident_id, name, str(qpath), digest, size, reason, now_iso()),
        )
        audit.record(conn, incident_id, actor, "evidence_quarantined",
                     {"filename": name, "sha256": digest, "size_bytes": size, "reason": reason})
        return {"outcome": "quarantined", "filename": name, "sha256": digest, "reason": reason}

    dup = conn.execute(
        "SELECT id FROM evidence WHERE incident_id = ? AND sha256 = ?", (incident_id, digest)
    ).fetchone()
    if dup:
        audit.record(conn, incident_id, actor, "evidence_duplicate",
                     {"filename": name, "sha256": digest, "duplicate_of": dup["id"]})
        return {"outcome": "duplicate", "filename": name, "sha256": digest, "duplicate_of": dup["id"]}

    ev_id = _next_evidence_id(conn, incident_id)
    path = config.evidence_dir() / incident_id / f"{ev_id}_{name}"
    _write_readonly(path, data)
    received = now_iso()
    conn.execute(
        "INSERT INTO evidence (id, incident_id, source_type, filename, stored_path, sha256, size_bytes, "
        "mime_guess, received_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (ev_id, incident_id, SOURCE_TYPES[ext], name, str(path), digest, size,
         {".eml": "message/rfc822", ".csv": "text/csv", ".json": "application/json",
          ".txt": "text/plain"}.get(ext, "text/plain"), received),
    )
    audit.record(conn, incident_id, actor, "evidence_accepted",
                 {"evidence_id": ev_id, "filename": name, "sha256": digest, "size_bytes": size,
                  "source_type": SOURCE_TYPES[ext]})
    return {"outcome": "accepted", "evidence_id": ev_id, "filename": name, "sha256": digest,
            "size_bytes": size, "source_type": SOURCE_TYPES[ext]}


def verify_evidence_file(row: sqlite3.Row) -> dict:
    """Re-hash the stored file and compare with the recorded SHA-256."""
    path = Path(row["stored_path"])
    if not path.exists():
        return {"evidence_id": row["id"], "status": "missing", "expected": row["sha256"], "actual": None}
    actual = sha256_hex(path.read_bytes())
    return {
        "evidence_id": row["id"],
        "status": "match" if actual == row["sha256"] else "mismatch",
        "expected": row["sha256"],
        "actual": actual,
    }


LABELS = {"match": "verified", "mismatch": "tampered", "missing": "missing"}


def record_integrity(conn: sqlite3.Connection, incident_id: str, row: sqlite3.Row) -> dict:
    """Re-hash one stored file and keep the result on the evidence row.

    Integrity says whether the stored bytes still match the hash taken at intake. It says
    nothing about whether the content is malicious, genuine or relevant.
    """
    check = verify_evidence_file(row)
    status = LABELS[check["status"]]
    conn.execute("UPDATE evidence SET integrity_status = ?, integrity_checked_at = ? "
                 "WHERE incident_id = ? AND id = ?", (status, now_iso(), incident_id, row["id"]))
    check["integrity_status"] = status
    return check

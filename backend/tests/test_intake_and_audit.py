import hashlib
import os
import sqlite3
import stat
from pathlib import Path

from app import config, intake
from conftest import upload

EML = (b"From: billing@acme-invoices.test\r\nTo: user@example.test\r\nSubject: Invoice 4471\r\n"
       b"Date: Sun, 22 Nov 2026 09:03:00 +0000\r\n\r\nPlease pay: http://acme-invoices.test/pay\r\n")


# ---------- filename handling ----------

def test_sanitize_strips_paths_and_unsafe_characters():
    assert intake.sanitize_filename("../../etc/passwd") == "passwd"
    assert intake.sanitize_filename("C:\\Users\\a\\inv oice(1).eml") == "inv_oice_1.eml"
    assert intake.sanitize_filename("") == "unnamed"
    assert intake.sanitize_filename("...") == "unnamed"
    assert len(intake.sanitize_filename("a" * 300 + ".txt")) <= 100


def test_traversal_filename_is_stored_inside_evidence_dir(client, incident):
    res = upload(client, incident["id"], "../../outside.txt", b"hello")
    assert res["outcome"] == "accepted"
    stored = list((config.evidence_dir() / incident["id"]).iterdir())
    assert len(stored) == 1
    assert config.evidence_dir() in stored[0].parents


# ---------- incidents ----------

def test_incident_ids_increment_and_list(client):
    a = client.post("/api/incidents", json={"title": "A"}).json()
    b = client.post("/api/incidents", json={"title": "B"}).json()
    assert (a["id"], b["id"]) == ("INC-001", "INC-002")
    assert len(client.get("/api/incidents").json()) == 2


def test_incident_validation(client):
    assert client.post("/api/incidents", json={"title": ""}).status_code == 422
    assert client.post("/api/incidents", json={"title": "x", "severity": "apocalyptic"}).status_code == 422


def test_unknown_incident_returns_404(client):
    assert client.get("/api/incidents/INC-999").status_code == 404
    r = client.post("/api/incidents/INC-999/evidence", files=[("files", ("a.txt", b"x"))])
    assert r.status_code == 404


def test_status_change_is_audited(client, incident):
    r = client.patch(f"/api/incidents/{incident['id']}/status", json={"status": "investigating"})
    assert r.json()["status"] == "investigating"
    events = client.get(f"/api/incidents/{incident['id']}/audit").json()
    assert [e["event_type"] for e in events] == ["incident_created", "status_changed"]


# ---------- accepted evidence ----------

def test_accepted_evidence_has_hash_id_and_readonly_file(client, incident):
    res = upload(client, incident["id"], "invoice_alert.eml", EML)
    assert res["outcome"] == "accepted"
    assert res["evidence_id"] == "EV-001"
    assert res["sha256"] == hashlib.sha256(EML).hexdigest()
    item = client.get(f"/api/incidents/{incident['id']}/evidence").json()[0]
    assert item["source_type"] == "email"
    assert item["trust_status"] == "unverified"
    assert item["analysis_status"] == "pending"
    path = next((config.evidence_dir() / incident["id"]).iterdir())
    assert path.read_bytes() == EML
    assert not (path.stat().st_mode & stat.S_IWUSR)


def test_evidence_ids_are_sequential_per_incident(client, incident):
    other = client.post("/api/incidents", json={"title": "Other"}).json()
    assert upload(client, incident["id"], "a.txt", b"one")["evidence_id"] == "EV-001"
    assert upload(client, incident["id"], "b.txt", b"two")["evidence_id"] == "EV-002"
    assert upload(client, other["id"], "c.txt", b"three")["evidence_id"] == "EV-001"


def test_duplicate_in_same_incident_is_skipped_and_logged(client, incident):
    upload(client, incident["id"], "a.txt", b"same bytes")
    res = upload(client, incident["id"], "copy_of_a.txt", b"same bytes")
    assert res["outcome"] == "duplicate" and res["duplicate_of"] == "EV-001"
    assert len(client.get(f"/api/incidents/{incident['id']}/evidence").json()) == 1
    types = [e["event_type"] for e in client.get(f"/api/incidents/{incident['id']}/audit").json()]
    assert "evidence_duplicate" in types


def test_same_bytes_in_different_incidents_are_both_accepted(client, incident):
    other = client.post("/api/incidents", json={"title": "Other"}).json()
    assert upload(client, incident["id"], "a.txt", b"shared")["outcome"] == "accepted"
    assert upload(client, other["id"], "a.txt", b"shared")["outcome"] == "accepted"


# ---------- quarantine and rejection ----------

def test_unsupported_extension_is_quarantined(client, incident):
    res = upload(client, incident["id"], "payload.exe", b"harmless text")
    assert res["outcome"] == "quarantined"
    assert "Unsupported" in res["reason"]
    assert client.get(f"/api/incidents/{incident['id']}/evidence").json() == []
    q = client.get(f"/api/incidents/{incident['id']}/quarantine").json()
    assert len(q) == 1 and q[0]["original_name"] == "payload.exe"


def test_executable_disguised_as_text_is_quarantined(client, incident):
    res = upload(client, incident["id"], "notes.txt", b"MZ\x90\x00\x03\x00\x00\x00 fake PE header")
    assert res["outcome"] == "quarantined"
    assert "executable" in res["reason"].lower()


def test_elf_and_zip_disguised_as_csv_are_quarantined(client, incident):
    assert upload(client, incident["id"], "a.csv", b"\x7fELF\x02\x01\x01")["outcome"] == "quarantined"
    assert upload(client, incident["id"], "b.csv", b"PK\x03\x04rest")["outcome"] == "quarantined"


def test_shebang_script_is_quarantined(client, incident):
    res = upload(client, incident["id"], "run.txt", b"#!/bin/sh\nrm -rf /tmp/nothing\n")
    assert res["outcome"] == "quarantined"


def test_binary_content_in_text_type_is_quarantined(client, incident):
    res = upload(client, incident["id"], "log.csv", b"ts,ip\n1,2\x00\x01\x02\x03\n")
    assert res["outcome"] == "quarantined"
    assert "Binary" in res["reason"]


def test_invalid_json_is_quarantined_valid_json_accepted(client, incident):
    assert upload(client, incident["id"], "bad.json", b"{not json")["outcome"] == "quarantined"
    assert upload(client, incident["id"], "good.json", b'{"events": []}')["outcome"] == "accepted"


def test_quarantined_file_is_stored_apart_from_evidence(client, incident):
    upload(client, incident["id"], "payload.exe", b"abc")
    assert not (config.evidence_dir() / incident["id"]).exists()
    assert len(list((config.quarantine_dir() / incident["id"]).iterdir())) == 1


def test_empty_file_is_rejected(client, incident):
    res = upload(client, incident["id"], "empty.txt", b"")
    assert res["outcome"] == "rejected"


def test_oversize_file_is_rejected(client, incident, monkeypatch):
    monkeypatch.setattr(config, "MAX_UPLOAD_BYTES", 100)
    res = upload(client, incident["id"], "big.txt", b"x" * 500)
    assert res["outcome"] == "rejected"
    assert client.get(f"/api/incidents/{incident['id']}/evidence").json() == []


def test_multiple_files_in_one_request(client, incident):
    r = client.post(
        f"/api/incidents/{incident['id']}/evidence",
        files=[("files", ("a.txt", b"one")), ("files", ("b.exe", b"two")), ("files", ("c.txt", b"three"))],
    )
    outcomes = [x["outcome"] for x in r.json()["results"]]
    assert outcomes == ["accepted", "quarantined", "accepted"]


# ---------- integrity re-check ----------

def test_integrity_check_detects_modified_file(client, incident):
    upload(client, incident["id"], "a.txt", b"original")
    ok = client.post(f"/api/incidents/{incident['id']}/evidence/verify").json()
    assert ok["checked"] == 1 and ok["failed"] == []

    path = next((config.evidence_dir() / incident["id"]).iterdir())
    os.chmod(path, 0o644)
    path.write_bytes(b"tampered")
    bad = client.post(f"/api/incidents/{incident['id']}/evidence/verify").json()
    assert bad["failed"] == ["EV-001"]
    assert bad["results"][0]["status"] == "mismatch"


def test_integrity_check_detects_missing_file(client, incident):
    upload(client, incident["id"], "a.txt", b"original")
    path = next((config.evidence_dir() / incident["id"]).iterdir())
    os.chmod(path, 0o644)
    path.unlink()
    res = client.post(f"/api/incidents/{incident['id']}/evidence/verify").json()
    assert res["results"][0]["status"] == "missing"


# ---------- audit ledger ----------

def _db():
    conn = sqlite3.connect(config.db_path())
    conn.row_factory = sqlite3.Row
    return conn


def test_audit_chain_is_valid_after_normal_use(client, incident):
    upload(client, incident["id"], "a.txt", b"one")
    upload(client, incident["id"], "b.exe", b"two")
    v = client.get(f"/api/incidents/{incident['id']}/audit/verify").json()
    assert v["valid"] is True and v["events"] == 3
    events = client.get(f"/api/incidents/{incident['id']}/audit").json()
    assert events[0]["prev_hash"] == "0" * 64
    assert events[1]["prev_hash"] == events[0]["hash"]


def test_audit_chain_detects_edited_event(client, incident):
    upload(client, incident["id"], "a.txt", b"one")
    upload(client, incident["id"], "b.txt", b"two")
    conn = _db()
    conn.execute("UPDATE audit_events SET actor = 'someone_else' WHERE incident_id = ? AND seq = 2",
                 (incident["id"],))
    conn.commit()
    conn.close()
    v = client.get(f"/api/incidents/{incident['id']}/audit/verify").json()
    assert v["valid"] is False and v["first_broken_seq"] == 2


def test_audit_chain_detects_deleted_event(client, incident):
    upload(client, incident["id"], "a.txt", b"one")
    upload(client, incident["id"], "b.txt", b"two")
    conn = _db()
    conn.execute("DELETE FROM audit_events WHERE incident_id = ? AND seq = 2", (incident["id"],))
    conn.commit()
    conn.close()
    v = client.get(f"/api/incidents/{incident['id']}/audit/verify").json()
    assert v["valid"] is False and v["first_broken_seq"] == 2


def test_audit_chains_are_independent_per_incident(client, incident):
    other = client.post("/api/incidents", json={"title": "Other"}).json()
    first_other = client.get(f"/api/incidents/{other['id']}/audit").json()[0]
    assert first_other["seq"] == 1 and first_other["prev_hash"] == "0" * 64


# ---------- dashboard ----------

def test_stats_and_activity(client, incident):
    upload(client, incident["id"], "a.txt", b"one")
    upload(client, incident["id"], "b.exe", b"two")
    s = client.get("/api/stats").json()
    assert s == {"incidents_total": 1, "incidents_open": 1, "evidence_total": 1,
                 "quarantined_total": 1, "findings_total": 0, "pending_approvals": 0, "integrity_alerts": 0,
                 "services_active": 0, "services_completed": 0, "services_awaiting_evidence": 0,
                 "services_awaiting_approval": 0, "qa_issues": 0, "unresolved_findings": 0}
    act = client.get("/api/activity?limit=2").json()
    assert len(act) == 2

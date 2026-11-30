"""End-to-end analysis through the API, using the synthetic sample cases."""
import os
from pathlib import Path

from app import config
from conftest import upload

SAMPLES = Path(__file__).resolve().parents[2] / "samples"


def load_case(client, name, title="Case"):
    inc = client.post("/api/incidents", json={"title": title, "category": "phishing"}).json()
    files = [("files", (p.name, p.read_bytes())) for p in sorted((SAMPLES / name).iterdir())]
    r = client.post(f"/api/incidents/{inc['id']}/evidence", files=files)
    assert all(x["outcome"] == "accepted" for x in r.json()["results"])
    return inc["id"]


def findings(client, iid):
    return client.get(f"/api/incidents/{iid}/findings").json()


def test_phishing_case_findings_and_links(client):
    iid = load_case(client, "fake-invoice")
    summary = client.post(f"/api/incidents/{iid}/analyze").json()
    assert summary["evidence_analyzed"] == 3 and summary["evidence_failed"] == 0

    found = findings(client, iid)
    rule_ids = {f["rule_id"] for f in found}
    assert {"R-EMAIL-001", "R-EMAIL-002", "R-EMAIL-003", "R-IOC-001", "R-NET-001", "R-NET-002",
            "R-NET-003", "R-END-001", "R-URL-001"} <= rule_ids

    titles = {f["title"] for f in found if f["rule_id"] == "R-IOC-001"}
    assert "Listed indicator: acme-invoices.test" in titles and "Listed indicator: 203.0.113.9" in titles
    ioc_hits = {f["description"].split("'")[1] for f in found if f["rule_id"] == "R-IOC-001"}
    assert {"acme-invoices.test", "payroll-update.test", "203.0.113.9"} <= ioc_hits
    assert any("Synthetic test file" in f["description"] for f in found)  # attachment hash matched

    conn = client.get(f"/api/incidents/{iid}/correlations").json()
    by_type = {}
    for c in conn:
        by_type.setdefault(c["link_type"], []).append(c)
    assert any(c["link_key"] == "domain:acme-invoices.test" and {c["evidence_a"], c["evidence_b"]} ==
               {"EV-002", "EV-003"} for c in by_type["direct"])
    assert all(c["classification"] == "observed" for c in by_type["direct"])
    assert all(c["classification"] == "inferred" for c in by_type["contextual"] + by_type["temporal"])
    assert "Timing alone does not show causation" in by_type["temporal"][0]["explanation"]


def test_every_finding_cites_existing_evidence_and_observations(client):
    iid = load_case(client, "fake-invoice")
    client.post(f"/api/incidents/{iid}/analyze")
    evidence_ids = {e["id"] for e in client.get(f"/api/incidents/{iid}/evidence").json()}
    obs_ids = {o["id"] for o in client.get(f"/api/incidents/{iid}/observations").json()}
    for f in findings(client, iid):
        assert f["evidence_ids"] and set(f["evidence_ids"]) <= evidence_ids
        assert set(f["observation_ids"]) <= obs_ids
    for c in client.get(f"/api/incidents/{iid}/correlations").json():
        assert {c["obs_a"], c["obs_b"]} <= obs_ids


def test_benign_case_is_not_escalated(client):
    iid = load_case(client, "benign-newsletter")
    summary = client.post(f"/api/incidents/{iid}/analyze").json()
    sev = summary["findings_by_severity"]
    assert sev["high"] == 0 and sev["medium"] == 0 and sev["low"] == 0
    only = findings(client, iid)
    assert len(only) == 1 and only[0]["severity"] == "info" and "ambiguous" in only[0]["title"].lower()


def test_rerun_is_idempotent(client):
    iid = load_case(client, "fake-invoice")
    first = client.post(f"/api/incidents/{iid}/analyze").json()
    second = client.post(f"/api/incidents/{iid}/analyze").json()
    assert first == second
    ids = [f["id"] for f in findings(client, iid)]
    assert len(ids) == len(set(ids)) == first["findings"]


def test_evidence_status_updates(client):
    iid = load_case(client, "benign-newsletter")
    client.post(f"/api/incidents/{iid}/analyze")
    assert {e["analysis_status"] for e in client.get(f"/api/incidents/{iid}/evidence").json()} == {"analyzed"}


def test_tampered_evidence_is_not_analysed_but_others_are(client):
    iid = load_case(client, "fake-invoice")
    target = next(p for p in (config.evidence_dir() / iid).iterdir() if p.name.endswith("network_events.csv"))
    os.chmod(target, 0o644)
    target.write_bytes(target.read_bytes() + b"2026-11-22T09:30:00Z,10.0.0.5,203.0.113.9,443,tcp,,allowed,d,u\n")
    summary = client.post(f"/api/incidents/{iid}/analyze").json()
    assert summary["evidence_failed"] == 1 and summary["evidence_analyzed"] == 2
    integrity = [f for f in findings(client, iid) if f["rule_id"] == "R-INT-001"]
    assert len(integrity) == 1 and integrity[0]["severity"] == "high" and integrity[0]["evidence_ids"] == ["EV-003"]
    # Nothing derived from the tampered file.
    assert not [o for o in client.get(f"/api/incidents/{iid}/observations").json() if o["evidence_id"] == "EV-003"]
    statuses = {e["id"]: e["analysis_status"] for e in client.get(f"/api/incidents/{iid}/evidence").json()}
    assert statuses["EV-003"] == "failed" and statuses["EV-002"] == "analyzed"


def test_missing_stored_file_is_reported(client):
    iid = load_case(client, "benign-newsletter")
    victim = next((config.evidence_dir() / iid).iterdir())
    os.chmod(victim, 0o644)
    victim.unlink()
    summary = client.post(f"/api/incidents/{iid}/analyze").json()
    assert summary["evidence_failed"] == 1
    assert any(f["rule_id"] == "R-INT-001" and "missing" in f["title"].lower() for f in findings(client, iid))


def test_text_note_indicators_and_command_strings(client):
    inc = client.post("/api/incidents", json={"title": "Analyst note"}).json()
    note = (b"User says they ran powershell -enc AAAA after clicking http://203.0.113.9/x.\n"
            b"Seen also: acme-invoices.test and report.csv")
    assert upload(client, inc["id"], "note.txt", note)["outcome"] == "accepted"
    client.post(f"/api/incidents/{inc['id']}/analyze")
    kinds = {(o["kind"], o["value"]) for o in client.get(f"/api/incidents/{inc['id']}/observations").json()}
    assert ("ip", "203.0.113.9") in kinds and ("domain", "acme-invoices.test") in kinds
    assert not any(v == "report.csv" for _, v in kinds)
    rule_ids = {f["rule_id"] for f in findings(client, inc["id"])}
    assert {"R-IOC-001", "R-FILE-003", "R-URL-001"} <= rule_ids


def test_unparseable_json_log_does_not_stop_the_run(client):
    inc = client.post("/api/incidents", json={"title": "Odd files"}).json()
    upload(client, inc["id"], "weird.json", b'{"just": "an object"}')
    upload(client, inc["id"], "plain.txt", b"nothing to see")
    summary = client.post(f"/api/incidents/{inc['id']}/analyze").json()
    assert summary["evidence_analyzed"] == 2 and summary["evidence_failed"] == 0


def test_analysis_is_audited_and_chain_stays_valid(client):
    iid = load_case(client, "fake-invoice")
    client.post(f"/api/incidents/{iid}/analyze")
    events = client.get(f"/api/incidents/{iid}/audit").json()
    assert events[-1]["event_type"] == "analysis_completed" and events[-1]["detail"]["findings"] > 0
    assert client.get(f"/api/incidents/{iid}/audit/verify").json()["valid"] is True


def test_analyze_with_no_evidence_and_unknown_incident(client):
    inc = client.post("/api/incidents", json={"title": "Empty"}).json()
    s = client.post(f"/api/incidents/{inc['id']}/analyze").json()
    assert s["findings"] == 0 and s["correlations"] == 0
    assert client.post("/api/incidents/INC-404/analyze").status_code == 404
    assert client.get("/api/incidents/INC-404/findings").status_code == 404


def test_observation_filter_and_ioc_list_endpoint(client):
    iid = load_case(client, "fake-invoice")
    client.post(f"/api/incidents/{iid}/analyze")
    urls = client.get(f"/api/incidents/{iid}/observations?kind=url").json()
    assert urls and all(o["kind"] == "url" for o in urls)
    listing = client.get("/api/ioc-list").json()
    assert "Synthetic" in listing["note"] and any(i["indicator"] == "203.0.113.9" for i in listing["items"])
    assert "available" in listing["yara"]

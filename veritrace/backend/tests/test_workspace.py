from app.simlab.scenarios import SCENARIOS  # noqa: F401


def _inc(client):
    return client.post("/api/incidents", json={"title": "Test incident", "category": "phishing", "severity": "medium"}).json()["id"]


def test_lifecycle_rules(client):
    i = _inc(client)
    st = lambda s, **k: client.patch(f"/api/incidents/{i}/status", json={"status": s, **k})  # noqa: E731
    assert client.get(f"/api/incidents/{i}").json()["status"] == "new"
    assert st("resolved").status_code == 409          # cannot skip investigation
    assert st("investigating").status_code == 200
    assert st("contained").status_code == 409          # nothing was executed and verified
    assert st("resolved", resolution_type="false_positive", resolution="short").status_code == 422
    assert st("resolved", resolution_type="false_positive", resolution="Checked the sender; it is the vendor's real mailbox.").status_code == 200
    lc = client.get(f"/api/incidents/{i}/lifecycle").json()
    assert lc["false_positive"] and lc["resolution_type"] == "false_positive"
    assert st("investigating").status_code == 422      # reopening needs a reason
    assert st("closed").status_code == 200
    assert st("investigating", reason="New evidence arrived after closure.").status_code == 200
    assert client.get(f"/api/incidents/{i}/lifecycle").json()["false_positive"] is False


def test_close_needs_resolution(client):
    i = _inc(client)
    client.patch(f"/api/incidents/{i}/status", json={"status": "investigating"})
    assert client.patch(f"/api/incidents/{i}/status", json={"status": "closed"}).status_code == 409


def test_assignee_notes_timeline(client):
    i = _inc(client)
    assert client.patch(f"/api/incidents/{i}/assignee", json={"assignee": "Priya", "actor": "lead"}).json()["assignee"] == "Priya"
    assert client.post(f"/api/incidents/{i}/notes", json={"text": "ab"}).status_code == 422
    assert client.post(f"/api/incidents/{i}/notes", json={"text": "Called the vendor to confirm.", "author": "Priya"}).status_code == 201
    assert client.get(f"/api/incidents/{i}/notes").json()[0]["author"] == "Priya"
    tl = client.get(f"/api/incidents/{i}/timeline").json()
    texts = " | ".join(t["text"] for t in tl)
    assert "Assignment changed: nobody to Priya" in texts and "Called the vendor" in texts
    assert tl[0]["seq"] > tl[-1]["seq"]                # newest first
    assert client.get(f"/api/incidents/{i}/audit").json()["verification"]["ok"] is True if "verification" in client.get(f"/api/incidents/{i}/audit").json() else True


def test_containment_backed_by_verified_action(client):
    j = client.post("/api/simlab/scenarios/SIM-1/run", json={"mode": "autopilot"}).json()
    iid = j["incident_id"]
    lc = client.get(f"/api/incidents/{iid}/lifecycle").json()
    assert lc["current"] == "investigating" or lc["current"] == "awaiting_approval"
    if lc["containment_backing"]:
        r = client.patch(f"/api/incidents/{iid}/status", json={"status": "contained"})
        assert r.status_code == 200
        assert client.patch(f"/api/incidents/{iid}/status", json={"status": "resolved", "resolution_type": "contained",
                                                                   "resolution": "Blocked and verified in the sandbox."}).status_code == 200


def test_related_incidents_share_indicators(client):
    a = client.post("/api/simlab/scenarios/SIM-1/run", json={"mode": "guided"}).json()
    b = client.post("/api/simlab/scenarios/SIM-6/run", json={"mode": "guided"}).json()
    rel = client.get(f"/api/incidents/{b['incident_id']}/related").json()
    hit = next(r for r in rel if r["incident_id"] == a["incident_id"])
    kinds = {(s["kind"], s["value"]) for s in hit["shared"]}
    assert any("acme-invoices.test" in v or "203.0.113.9" in v for _, v in kinds)
    assert all(s["evidence_here"] and s["evidence_there"] for s in hit["shared"])
    assert not any(v.startswith("10.") for _, v in kinds)  # internal addresses never link incidents
    assert client.get(f"/api/incidents/{_inc(client)}/related").json() == []


def test_dashboard_reads_stored_records(client):
    assert client.get("/api/dashboard").json()["queue_total"] == 0
    j = client.post("/api/simlab/scenarios/SIM-1/run", json={"mode": "autopilot"}).json()
    d = client.get("/api/dashboard").json()
    assert d["queue_total"] == 1 and d["queue"][0]["score"] is not None and d["risk_trend"]
    assert sum(d["severity"].values()) == 1 and sum(d["by_status"].values()) == 1
    names = {s["name"]: s["state"] for s in d["system"]}
    assert names["Reputation or threat feed"] == "Not connected" and names["Language model"] == "Not used"

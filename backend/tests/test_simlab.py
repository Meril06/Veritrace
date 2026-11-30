import pytest

from app.simlab.scenarios import SCENARIOS


def test_scenarios_listed_and_labelled(client):
    r = client.get("/api/simlab/scenarios").json()
    assert "synthetic" in r["label"].lower() and len(r["scenarios"]) == 6
    assert {s["difficulty"] for s in r["scenarios"]} == {"Easy", "Medium", "Hard"}
    for s in SCENARIOS:
        for name, data in s["build"]().items():
            if name.endswith(".eml"):
                assert b"X-VERITRACE-SIMULATION" in data  # never mistakable for a real message


def test_unknown_scenario_and_bad_mode(client):
    assert client.post("/api/simlab/scenarios/SIM-99/run", json={"mode": "guided"}).status_code == 404
    assert client.post("/api/simlab/scenarios/SIM-1/run", json={"mode": "x"}).status_code == 422


def test_guided_stops_for_a_person(client):
    j = client.post("/api/simlab/scenarios/SIM-1/run", json={"mode": "guided"}).json()
    assert j["status"] in ("awaiting_evidence", "awaiting_approval") and j["autopilot_steps"] == []


@pytest.mark.parametrize("sid", [s["id"] for s in SCENARIOS])
def test_autopilot_finishes_every_scenario_honestly(client, sid):
    j = client.post(f"/api/simlab/scenarios/{sid}/run", json={"mode": "autopilot"}).json()
    assert j["status"] in ("completed", "completed_with_unresolved_risks", "partially_completed")
    a = client.get(f"/api/incidents/{j['incident_id']}/reasoning").json()["payload"]["assessment"]
    assert a["verdict"] != "Likely malicious" or a["confidence"] != "Low"
    if a["classification"].startswith("Phishing"):
        assert a["verdict"].startswith("Suspicious") or a["verdict"] == "Likely malicious"
    svc = client.get(f"/api/services/{j['service_id']}").json()
    for act in svc["actions"]:  # autopilot is visible in the records and never self-approves
        if act["approval"]:
            assert act["approval"]["approver"] == "simlab-approver (simulation)" != act["proposed_by"]


def test_redirect_is_never_followed(client):
    j = client.post("/api/simlab/scenarios/SIM-3/run", json={"mode": "autopilot"}).json()
    f = client.get(f"/api/incidents/{j['incident_id']}/findings").json()
    assert any("never visited" in x["description"] for x in f if x["rule_id"] == "R-URL-001")


def test_brand_and_campaign_scenarios(client):
    j2 = client.post("/api/simlab/scenarios/SIM-2/run", json={"mode": "autopilot"}).json()
    a = client.get(f"/api/incidents/{j2['incident_id']}/reasoning").json()["payload"]["assessment"]
    assert a["brand_matches"] and "impersonation" in a["classification"].lower()
    j6 = client.post("/api/simlab/scenarios/SIM-6/run", json={"mode": "autopilot"}).json()
    corr = client.get(f"/api/incidents/{j6['incident_id']}/correlations").json()
    assert corr and all(c["evidence_a"] != c["evidence_b"] for c in corr)


def test_redirect_gap_is_disclosed_for_shortener(client):
    j = client.post("/api/simlab/scenarios/SIM-3/run", json={"mode": "autopilot"}).json()
    a = client.get(f"/api/incidents/{j['incident_id']}/reasoning").json()["payload"]["assessment"]
    gaps = [m["gap"] for m in a["missing_evidence"]]
    assert any("Redirect chain was not followed" in g and "shortener" in g for g in gaps)

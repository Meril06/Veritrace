"""The firm-in-a-day simulation and the weekly client report."""
from test_security import PW, login, secure  # noqa: F401  (secure is a fixture)

from app.security import store

H = {"X-Requested-With": "veritrace"}


def test_day_runs_through_the_real_pipeline(client):
    r = client.post("/api/firm/simulate-day", headers=H)
    assert r.status_code == 201, r.text
    d = r.json()
    assert d["requests"] == 20 and len(d["rows"]) == 20
    assert sum(d["lanes"].values()) == 20
    assert d["lanes"]["agents"] > 0 and d["lanes"]["person"] > 0
    # it approves nothing: nothing is executed, so every protective step is still waiting for a named person
    acts = [a for row in d["rows"] for a in client.get(f"/api/incidents/{_inc(client, row['service_id'])}/actions").json()]
    assert acts and all(a["status"] in ("pending_approval", "blocked", "rejected") for a in acts)
    assert d["decisions_for_people"] == sum(1 for a in acts if a["status"] == "pending_approval")
    # the firm desk holds the same cases the simulation says need a person
    queue = {i["service_id"] for i in client.get("/api/firm/escalations").json()}
    assert {r["service_id"] for r in d["rows"] if r["lane"] == "person"} <= queue
    # every case keeps a valid audit chain
    for row in d["rows"][:5]:
        assert client.get(f"/api/incidents/{_inc(client, row['service_id'])}/audit/verify").json()["valid"]


def test_a_second_day_adds_new_cases(client):
    a = client.post("/api/firm/simulate-day", headers=H).json()
    b = client.post("/api/firm/simulate-day", headers=H).json()
    assert {r["service_id"] for r in a["rows"]}.isdisjoint({r["service_id"] for r in b["rows"]})
    assert len(client.get("/api/services").json()) == 40


def _inc(client, sid):
    return client.get(f"/api/services/{sid}").json()["incident_id"]


def test_weekly_report_matches_the_records(client):
    d = client.post("/api/firm/simulate-day", headers=H).json()
    mine = [r for r in d["rows"] if r["customer"] == "Acme Clinic"]
    w = client.get("/api/firm/clients/Acme Clinic/weekly").json()
    assert w["totals"]["opened"] == len(mine) == len(w["cases"])
    assert w["totals"]["fixes_in_review"] == sum(1 for r in mine if r["actions_waiting"])
    assert w["totals"]["protective_steps_applied"] == 0
    assert all(c["service_id"] in {r["service_id"] for r in mine} for c in w["cases"])
    assert len(w["limits"]) >= 1                       # waivers are disclosed, not hidden
    other = client.get("/api/firm/clients/Nobody Ltd/weekly").json()
    assert other["totals"]["opened"] == 0 and other["cases"] == []


def test_client_sees_only_their_own_weekly_report(secure):
    from app.service import manager  # noqa: F401
    store.create_user("acme-user", "client", "default", PW, "Acme Clinic")
    store.create_user("boss", "analyst", "default", PW, "")
    boss = login(secure, "boss")
    assert boss.post("/api/firm/simulate-day", headers=H).status_code == 201
    acme = login(secure, "acme-user")
    w = acme.get("/api/portal/weekly")
    assert w.status_code == 200 and w.json()["customer"] == "Acme Clinic"
    assert all(c["service_id"] for c in w.json()["cases"])
    assert acme.get("/api/portal/weekly?customer=Globex Logistics").json()["customer"] == "Acme Clinic"
    assert acme.post("/api/firm/simulate-day", headers=H).status_code == 403
    assert acme.get("/api/firm/clients/Globex Logistics/weekly").status_code == 403


def test_waiver_page_lists_every_continue_without_evidence(client):
    d = client.post("/api/firm/simulate-day", headers=H).json()
    w = client.get("/api/firm/waivers").json()
    waived = {r["service_id"] for r in d["rows"] if client.get(f"/api/services/{r['service_id']}").json()["waiver"]}
    assert {x["service_id"] for x in w} == waived and waived
    assert all(x["reason"] and x["waived_by"] and x["disclosed"] for x in w)

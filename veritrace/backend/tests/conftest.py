import os

os.environ["VERITRACE_AUTH"] = "off"  # module-scoped fixtures run before the per-test fixture

import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("VERITRACE_DATA", str(tmp_path / "data"))
    monkeypatch.setenv("VERITRACE_AUTH", "off")
    from app.security import ratelimit
    ratelimit.reset()
    from app.main import app

    with TestClient(app) as c:
        yield c


@pytest.fixture()
def incident(client):
    r = client.post("/api/incidents", json={"title": "Fake invoice email", "category": "phishing",
                                            "severity": "high"})
    assert r.status_code == 201
    return r.json()


def upload(client, incident_id, name, data):
    r = client.post(f"/api/incidents/{incident_id}/evidence", files=[("files", (name, data))])
    assert r.status_code == 200, r.text
    return r.json()["results"][0]

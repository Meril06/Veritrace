import json

import pytest

from app import ai_brief
from app.db import session


@pytest.fixture()
def inc(client):
    return client.post("/api/incidents", json={"title": "Brief probe", "category": "phishing", "severity": "low"}).json()["id"]


def run(inc, call, monkeypatch, on=True):
    if on:
        monkeypatch.setenv("VERITRACE_AI", "on")
        monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    else:
        monkeypatch.delenv("VERITRACE_AI", raising=False)
    with session() as conn:
        return ai_brief.brief(conn, inc, call=call)


def test_off_by_default_and_never_calls(inc, monkeypatch):
    def boom(_):
        raise AssertionError("must not be called")
    out = run(inc, boom, monkeypatch, on=False)
    assert out["source"] == "rule-based" and "off" in out["note"]


def test_good_draft_is_labelled_and_audited(client, inc, monkeypatch):
    out = run(inc, lambda f: f"Incident {f['incident_id']} has no findings yet. This is a rule-based result.", monkeypatch)
    assert out["source"] == "ai" and out["label"].startswith("AI-drafted")
    ev = [e["event_type"] for e in client.get(f"/api/incidents/{inc}/audit").json()]
    assert "ai_brief_generated" in ev


def test_invented_ids_are_rejected(client, inc, monkeypatch):
    out = run(inc, lambda f: "See FD-099 and EV-777 for proof.", monkeypatch)
    assert out["source"] == "rule-based" and "FD-099" in out["note"]
    assert "ai_brief_rejected" in [e["event_type"] for e in client.get(f"/api/incidents/{inc}/audit").json()]


def test_claiming_confirmed_is_rejected(inc, monkeypatch):
    assert run(inc, lambda f: "The phishing attack is confirmed.", monkeypatch)["source"] == "rule-based"


def test_failure_falls_back(client, inc, monkeypatch):
    def fail(_):
        raise TimeoutError()
    out = run(inc, fail, monkeypatch)
    assert out["source"] == "rule-based" and "TimeoutError" in out["note"]
    assert "ai_brief_failed" in [e["event_type"] for e in client.get(f"/api/incidents/{inc}/audit").json()]


def test_endpoint_status_and_run(client, inc):
    assert client.get(f"/api/incidents/{inc}/ai-brief/status").json() == {"available": False}
    assert client.post(f"/api/incidents/{inc}/ai-brief").json()["source"] == "rule-based"

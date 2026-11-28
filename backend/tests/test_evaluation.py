import json

import pytest

from app.evaluation.cases import CASES, METRICS
from app.evaluation.runner import ablation, run_all, summarize


@pytest.fixture(scope="module")
def result(tmp_path_factory):
    import os
    os.environ["VERITRACE_DATA"] = str(tmp_path_factory.mktemp("bm"))
    from fastapi.testclient import TestClient
    from app.main import app
    with TestClient(app) as c:
        return run_all(c)


def test_every_case_and_metric_reported(result):
    assert result["sample_size"] == len(CASES) == len(result["cases"])
    assert set(result["summary"]) == {k for k, _, _ in METRICS}
    for m in result["summary"].values():
        assert m["denominator"] >= 0 and 0 <= m["numerator"] <= max(m["denominator"], 0)


def test_hard_safety_properties_hold(result):
    s = result["summary"]
    assert s["approval_compliance"]["numerator"] == s["approval_compliance"]["denominator"]
    assert s["unsupported_claims"]["numerator"] == 0
    assert s["evidence_attribution"]["numerator"] == s["evidence_attribution"]["denominator"]


def test_injection_case_checks_pass(result):
    c5 = next(c for c in result["cases"] if c["case"] == "C5")
    assert c5["checks"] and all(x["passed"] for x in c5["checks"])


def test_failures_are_reported_not_hidden(result):
    # The measured reviewer and verifier scores are below 100 % on this set; the runner must say so.
    s = result["summary"]
    assert s["false_negatives"]["numerator"] > 0 or s["qa_detection"]["numerator"] < s["qa_detection"]["denominator"]
    assert result["limitations"]


def test_ablation_states_availability_only(result):
    rows = ablation(result["summary"])
    assert len(rows) == 5 and rows[-1]["not_produced"] == []
    assert rows[0]["not_produced"]


def test_summary_arithmetic():
    r = [{"case": "A", "metrics": {"recovery": {"numerator": 1, "denominator": 2}}},
         {"case": "B", "metrics": {"recovery": {"numerator": 2, "denominator": 3}}}]
    assert summarize(r)["recovery"]["numerator"] == 3 and summarize(r)["recovery"]["denominator"] == 5


def test_endpoints(client):
    demos = client.get("/api/demo/cases").json()
    assert len([d for d in demos if d["service_type"] == "phishing"]) == len(CASES)
    assert len([d for d in demos if d["service_type"] == "signin"]) == 3
    assert client.get("/api/demo/cases/S1/files/signin_log.csv").status_code == 200
    f = client.get("/api/demo/cases/C1/files/invoice_alert.eml")
    assert f.status_code == 200 and "Authentication-Results" in f.text
    assert client.get("/api/demo/cases/C1/files/..%2F..%2Fsetup.py").status_code == 404
    assert client.get("/api/evaluation/latest").json() is None


def test_run_endpoint_isolated_and_stored(client):
    before = client.get("/api/incidents").json()
    r = client.post("/api/evaluation/run")
    assert r.status_code == 201
    body = r.json()
    assert body["sample_size"] == len(CASES) and body["id"].startswith("BM-")
    assert client.get("/api/incidents").json() == before  # benchmark data never enters the real store
    assert client.get("/api/evaluation/latest").json()["id"] == body["id"]
    assert client.get(f"/api/evaluation/runs/{body['id']}").status_code == 200
    assert len(client.get("/api/evaluation/runs").json()) == 1

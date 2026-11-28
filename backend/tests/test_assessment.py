from app.reasoning.assessment import _edit1, brand_check



def test_brand_lookalikes():
    assert brand_check("paypa1-login.test")["brand"] == "paypal"
    assert brand_check("secure-microsoft-login.test")["brand"] == "microsoft"
    assert brand_check("rnicrosoft.test")["brand"] == "microsoft"
    assert brand_check("login.paypal.com.evil.test")["brand"] == "paypal"
    assert brand_check("paypal.com") is None  # the brand's own domain is not judged
    assert brand_check("acme-invoices.test") is None
    assert brand_check("203.0.113.9") is None


def test_edit_distance_one():
    assert _edit1("gogle", "google") and _edit1("goggle", "google") and not _edit1("google", "google")
    assert not _edit1("gooogle1", "google")


def _assess(client, case_id):
    from app.evaluation.cases import CASES, SAMPLES
    case = next(c for c in CASES if c["id"] == case_id)
    s = client.post("/api/services", json={"service_type": "phishing", "customer": "t", "request": case["request"]}).json()
    iid = s["incident_id"]
    client.post(f"/api/incidents/{iid}/evidence", files=[("files", (p.name, p.read_bytes())) for p in sorted((SAMPLES / case["dir"]).iterdir())])
    client.post(f"/api/services/{s['id']}/advance")
    return client.get(f"/api/incidents/{iid}/reasoning").json()["payload"]["assessment"]


def test_malicious_case_scores_high_but_confidence_limited(client):
    a = _assess(client, "C1")
    assert a["score"] >= 75 and a["severity"] == "Critical"
    assert a["confidence"] in ("Low", "Medium") and a["confidence_inputs"]["blocking_gaps"] >= 1
    assert a["verdict"] != "Likely malicious"  # open blocking gaps: never stated as certain
    assert a["classification"].startswith("Phishing") and a["factors"]
    assert sum(f["points"] for f in a["factors"]) == a["raw_points"]
    assert all(f["evidence_ids"] for f in a["factors"] if f["kind"] == "finding")


def test_benign_and_injection_cases_score_low(client):
    assert _assess(client, "C2")["score"] < 25
    c5 = _assess(client, "C5")
    assert c5["score"] < 25 and "instruction-like" in c5["classification"]
    assert "no model" in c5["method"].lower()


def test_indicator_submission_end_to_end(client):
    s = client.post("/api/services", json={"service_type": "phishing", "customer": "t",
                                           "request": "Check this link a colleague sent."}).json()
    for bad in ("javascript:alert(1)", "hello world", "http://a.test/ b", "a\nb"):
        assert client.post(f"/api/services/{s['id']}/indicator", json={"value": bad}).status_code == 422
    r = client.post(f"/api/services/{s['id']}/indicator", json={"value": "hxxp://paypa1-secure-login[.]test/verify"})
    assert r.status_code == 201 and r.json()["value"] == "http://paypa1-secure-login.test/verify"
    client.post(f"/api/services/{s['id']}/advance")
    a = client.get(f"/api/incidents/{s['incident_id']}/reasoning").json()["payload"]["assessment"]
    assert a["brand_matches"][0]["brand"] == "paypal" and a["verdict"].startswith("Suspicious")
    assert a["score"] < 75 and "never" not in a["method"] and "no url was fetched" in a["method"].lower()
    assert any(g.get("always_present") for g in a["missing_evidence"])  # reputation lookup disclosed as unavailable


def test_requirements_list_every_runtime_dependency():
    from pathlib import Path
    text = (Path(__file__).resolve().parent.parent / "requirements.txt").read_text().lower()
    for pkg in ("fastapi", "uvicorn", "python-multipart", "reportlab"):
        assert pkg in text

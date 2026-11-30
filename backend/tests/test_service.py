from helpers import sample_files


def _svc(client, files, **kw):
    r = client.post("/api/services", json={"service_type": "phishing", "customer": "Acme",
                                            "request": "Please check this suspicious invoice email.", **kw})
    assert r.status_code == 201, r.text
    s = r.json()
    r = client.post(f"/api/incidents/{s['incident_id']}/evidence", files=[("files", f) for f in files])
    assert r.status_code in (200, 201), r.text
    return s["id"], s["incident_id"]


def _adv(client, sid):
    r = client.post(f"/api/services/{sid}/advance")
    assert r.status_code == 200, r.text
    return r.json()


def _task(s, tid):
    return next(t for t in s["tasks"] if t["id"] == tid)


def test_catalogue_and_coming_soon(client):
    cat = client.get("/api/catalogue").json()
    assert cat[0]["status"] == "available"
    r = client.post("/api/services", json={"service_type": "incident", "customer": "A", "request": "check this"})
    assert r.status_code == 409


def test_create_has_contract_and_plan(client):
    r = client.post("/api/services", json={"service_type": "phishing", "customer": "Acme",
                                            "request": "Check this email please"}).json()
    assert r["status"] == "accepted" and len(r["tasks"]) == 15
    assert r["contract"]["required_tasks"] and r["contract"]["acceptance_criteria"]
    assert {e["event"] for e in r["events"]} >= {"request_received", "contract_created", "tasks_planned"}


def test_pauses_for_evidence_when_no_email(client):
    r = client.post("/api/services", json={"service_type": "phishing", "customer": "Acme",
                                            "request": "Check this email please"}).json()
    s = _adv(client, r["id"])
    assert s["status"] == "awaiting_evidence" and s["pause"]["type"] == "evidence_request"


def test_full_run_waiver_approval_and_completion(client):
    sid, iid = _svc(client, sample_files("fake-invoice"))
    s = _adv(client, sid)
    assert s["status"] == "awaiting_evidence", s["status"]
    assert client.post(f"/api/services/{sid}/continue-without-evidence",
                       json={"actor": "cust", "reason": "short"}).status_code == 422
    r = client.post(f"/api/services/{sid}/continue-without-evidence",
                    json={"actor": "cust", "reason": "Endpoint logs are not available from the customer."})
    assert r.status_code == 200
    s = r.json()
    assert s["status"] == "awaiting_approval", (s["status"], s["pause"], [(t["id"], t["status"]) for t in s["tasks"]])
    assert _task(s, "T-09")["output"]["verdict"] == "Report ready"
    for a in [a for a in s["actions"] if a["status"] == "pending_approval"]:
        r = client.post(f"/api/incidents/{iid}/actions/{a['id']}/approve", json={"approver": "lead", "note": "ok"})
        assert r.status_code == 200, r.text
    s = _adv(client, sid)
    assert s["status"] in ("completed", "completed_with_unresolved_risks")
    assert s["outcome"]["limitations"], "waiver must be carried as a limitation"
    assert s["status"] == "completed_with_unresolved_risks"
    assert _task(s, "T-15")["status"] == "completed"
    assert client.get(f"/api/incidents/{iid}/audit/verify").json()["valid"] is True


def test_retry_recovers(client):
    sid, _ = _svc(client, sample_files("benign-newsletter"),
                  simulate_failure={"kind": "tool_timeout", "task": "T-07", "times": 1})
    s = _adv(client, sid)
    t = _task(s, "T-07")
    assert t["status"] == "completed" and t["attempt"] == 2
    assert any(e["event"] == "task_attempt_failed" for e in s["events"])


def test_analysis_fallback_is_disclosed_and_partial(client):
    sid, _ = _svc(client, sample_files("benign-newsletter"),
                  simulate_failure={"kind": "tool_timeout", "task": "T-02", "times": 2})
    s = _adv(client, sid)
    assert _task(s, "T-02")["status"] == "degraded"
    assert any("fallback" in l["text"] for l in s["limitations"])
    assert any(e["event"] == "fallback_started" for e in s["events"])
    if s["status"] not in PAUSED:
        assert s["status"] == "partially_completed"


PAUSED = {"awaiting_evidence", "awaiting_approval", "blocked"}


def test_failed_task_does_not_hide_and_skips_dependents(client):
    sid, _ = _svc(client, sample_files("benign-newsletter"),
                  simulate_failure={"kind": "tool_timeout", "task": "T-07", "times": 2})
    s = _adv(client, sid)
    assert _task(s, "T-07")["status"] == "failed"
    assert _task(s, "T-09")["status"] == "skipped"
    assert s["status"] == "failed"


def test_new_evidence_triggers_replan(client):
    sid, iid = _svc(client, sample_files("benign-newsletter"))
    s = _adv(client, sid)
    client.post(f"/api/incidents/{iid}/evidence", files=[("files", f) for f in sample_files("conflicting-evidence")[:1]])
    s = _adv(client, sid)
    assert any(e["event"] == "replanned" for e in s["events"])


def test_failed_verification_is_never_reported_as_success(client):
    sid, iid = _svc(client, sample_files("fake-invoice"), simulate_failure={"kind": "sandbox_drift"})
    _adv(client, sid)
    s = client.post(f"/api/services/{sid}/continue-without-evidence",
                    json={"actor": "cust", "reason": "Endpoint logs are not available from the customer."}).json()
    for a in [a for a in s["actions"] if a["status"] == "pending_approval"]:
        client.post(f"/api/incidents/{iid}/actions/{a['id']}/approve", json={"approver": "lead", "note": "ok"})
    s = _adv(client, sid)
    assert any(e["event"] == "simulated_drift" for e in s["events"])
    assert any(a["status"] == "verification_failed" for a in s["actions"])
    assert s["status"] == "partially_completed" and any("not shown" in r for r in s["outcome"]["reasons"])


def _finished(client):
    sid, iid = _svc(client, sample_files("fake-invoice"))
    _adv(client, sid)
    s = client.post(f"/api/services/{sid}/continue-without-evidence",
                    json={"actor": "cust", "reason": "Endpoint logs are not available from the customer."}).json()
    for a in [a for a in s["actions"] if a["status"] == "pending_approval"]:
        client.post(f"/api/incidents/{iid}/actions/{a['id']}/approve", json={"approver": "lead", "note": "ok"})
    return sid, iid, _adv(client, sid)


def test_report_has_every_required_section_in_all_three_formats(client):
    sid, iid, s = _finished(client)
    j = client.get(f"/api/services/{sid}/report/json")
    assert j.status_code == 200
    d = j.json()
    for k in ("executive_summary", "service", "customer_request", "scope", "evidence", "integrity", "findings",
              "indicators", "timeline", "hypotheses", "contradictions", "evidence_gaps", "severity", "remediation",
              "approvals", "executions", "verifications", "qa", "limitations", "unresolved_risks", "audit_history"):
        assert k in d, k
    assert d["service"]["id"] == sid and d["limitations"] and d["audit_history"]
    h = client.get(f"/api/services/{sid}/report")
    assert h.headers["content-type"].startswith("text/html")
    assert "<script" not in h.text and "http://" not in h.text.replace("http://acme-invoices.test", "")
    for title in ("Executive summary", "Evidence gaps", "Verification", "Unresolved risks", "Audit history"):
        assert title in h.text
    p = client.get(f"/api/services/{sid}/report/pdf")
    assert p.content[:5] == b"%PDF-" and len(p.content) > 3000


def test_report_text_is_escaped(client):
    sid, iid, s = _finished(client)
    from app.service import report as r
    d = client.get(f"/api/services/{sid}/report/json").json()
    d["customer_request"] = "<script>alert(1)</script>"
    out = r.render_html(d)
    assert "<script>alert" not in out and "&lt;script&gt;" in out


def test_report_digest_changes_with_content_and_versions_are_kept(client):
    sid, iid, s = _finished(client)
    v1 = client.get(f"/api/services/{sid}/report/json").json()
    r = client.post(f"/api/services/{sid}/report")
    assert r.status_code == 201 and r.json()["version"] == 2
    assert [x["version"] for x in client.get(f"/api/services/{sid}/reports").json()] == [2, 1]
    old = client.get(f"/api/services/{sid}/report/json?version=1").json()
    assert old["digest"] == v1["digest"] and old["report_version"] == 1


def test_a_report_alone_does_not_complete_a_service(client):
    """Verification failed: the report exists, the status must still not be a success."""
    sid, iid = _svc(client, sample_files("fake-invoice"), simulate_failure={"kind": "sandbox_drift"})
    _adv(client, sid)
    s = client.post(f"/api/services/{sid}/continue-without-evidence",
                    json={"actor": "cust", "reason": "Endpoint logs are not available from the customer."}).json()
    for a in [a for a in s["actions"] if a["status"] == "pending_approval"]:
        client.post(f"/api/incidents/{iid}/actions/{a['id']}/approve", json={"approver": "lead", "note": "ok"})
    s = _adv(client, sid)
    assert client.get(f"/api/services/{sid}/report").status_code == 200
    assert s["status"] == "partially_completed"
    dims = {x["dimension"]: x["result"] for x in client.post(f"/api/services/{sid}/complete").json()["dimensions"]}
    assert dims["Report"] == "pass" and dims["Verification"] == "fail"


def test_completion_engine_assesses_nine_dimensions(client):
    sid, iid, s = _finished(client)
    out = client.post(f"/api/services/{sid}/complete").json()
    assert [d["dimension"] for d in out["dimensions"]] == [
        "Required tasks", "Required deliverables", "Evidence analysis", "Quality review", "Limitation disclosure",
        "Approval", "Execution", "Verification", "Report"]
    assert out["status"] == s["status"]


def test_report_before_assessment_is_refused_and_missing_report_is_404(client):
    r = client.post("/api/services", json={"service_type": "phishing", "customer": "A", "request": "Check this email"}).json()
    assert client.get(f"/api/services/{r['id']}/report").status_code == 404
    assert client.post(f"/api/services/{r['id']}/report").status_code == 409


def test_history_is_versioned_and_shows_changes(client):
    sid, iid, s = _finished(client)
    h = client.get(f"/api/services/{sid}/history").json()
    assert len(h) >= 5 and [x["version"] for x in h] == list(range(1, len(h) + 1))
    assert h[0]["changes"] == ["Initial record"]
    assert any(x["kind"] == "report" for x in h) and any(x["kind"] == "waiver" for x in h)
    last = client.get(f"/api/services/{sid}/history/{len(h)}").json()["snapshot"]
    for area in ("request", "contract", "tasks", "evidence", "findings", "hypotheses", "qa", "actions", "approvals",
                 "execution", "verification", "report"):
        assert area in last
    assert last["report"]["version"] >= 1
    assert client.get(f"/api/services/{sid}/history/999").status_code == 404


def test_intake_fields_are_kept(client):
    r = client.post("/api/services", json={"service_type": "phishing", "customer": "Acme", "request": "Check this email",
                                            "incident_date": "2026-11-20", "affected_asset": "mail gateway",
                                            "context": "Finance team", "business_impact": "Payment risk"}).json()
    ci = r["contract"]["customer_input"]
    assert ci["affected_asset"] == "mail gateway" and ci["business_impact"] == "Payment risk"
    assert client.get(f"/api/incidents/{r['incident_id']}").json()["affected"] == "mail gateway"


def test_agent_view_reads_real_records(client):
    from app.evaluation.cases import CASES, SAMPLES
    case = next(c for c in CASES if c["id"] == "C4")
    s = client.post("/api/services", json={"service_type": "phishing", "customer": "t", "request": case["request"],
                                           "simulate_failure": case["fault"]}).json()
    iid = s["incident_id"]
    client.post(f"/api/incidents/{iid}/evidence", files=[("files", (p.name, p.read_bytes())) for p in sorted((SAMPLES / case["dir"]).iterdir())])
    r = client.post(f"/api/services/{s['id']}/advance").json()
    while r["status"] == "awaiting_evidence":
        client.post(f"/api/services/{s['id']}/continue-without-evidence", json={"actor": "a", "reason": "No further evidence exists."})
        r = client.post(f"/api/services/{s['id']}/advance").json()
    a = client.get(f"/api/services/{s['id']}/agents").json()
    names = [g["name"] for g in a["agents"]]
    assert names == ["Intake Agent", "Intelligence Agent", "Investigation Agent", "Correlation Agent", "Risk Agent",
                     "Response Agent", "Reporting Agent", "Supervisor Agent"]
    inv = next(g for g in a["agents"] if g["id"] == "investigation")
    assert inv["status"] == "Completed with fallback" and inv["unavailable"] and inv["log"]
    assert "calls no model itself" in a["note"].lower() and "case agent" in a["note"].lower()
    sup = next(g for g in a["agents"] if g["id"] == "supervisor")
    assert all(v["result"] != "FAIL" for v in sup["validations"])
    # every logged event belongs to a task of that agent
    for g in a["agents"]:
        ids = {t["id"] for t in g["tasks"]}
        assert all(e["task_id"] in ids for e in g["log"])

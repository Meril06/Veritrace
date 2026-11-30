"""Customer portal, service timers, escalation queue and the client list."""
from datetime import datetime, timedelta, timezone

from helpers import sample_files
from test_security import PW, login, make, secure  # noqa: F401  (secure is a fixture)

from app import sla
from app.security import store

WAIVER = {"reason": "The customer cannot supply endpoint logs this week."}


def _client_user(secure, username, customer):
    store.create_user(username, "client", "default", PW, customer)
    return login(secure, username)


def _submit(c, files="fake-invoice"):
    case = c.post("/api/portal/cases", json={"service_type": "phishing", "request": "Please check this suspicious invoice email."})
    assert case.status_code == 201, case.text
    cid = case.json()["id"]
    up = c.post(f"/api/portal/cases/{cid}/evidence", files=[("files", f) for f in sample_files(files)])
    assert up.status_code == 200, up.text
    return cid, up.json()["case"]


# ------------------------------------------------------------------ the portal
def test_client_submits_and_sees_plain_words(secure):
    acme = _client_user(secure, "acme-user", "Acme Clinic")
    cid, case = _submit(acme)
    assert case["status"] == "awaiting_evidence" and case["status_label"] == "We need something from you"
    assert case["needs_from_you"]["kind"] == "evidence" and case["needs_from_you"]["items"]
    assert [s["state"] for s in case["stages"]][:2] == ["done", "waiting_on_you"]
    assert case["timing"]["paused"] is True and case["report"]["available"] is False
    case = acme.post(f"/api/portal/cases/{cid}/continue", json=WAIVER).json()
    assert case["status_label"] == "Our team is reviewing the proposed fixes" and case["protective_steps"]["in_review"] == 7
    assert case["needs_from_you"] is None and any("continue without" in l.lower() for l in case["limitations"])
    blob = str(case).lower()
    assert "audit" not in blob and "act-00" not in blob and "ai_agent" not in blob       # no internals
    assert acme.get("/api/portal/me").json() == {"customer": "Acme Clinic", "username": "acme-user", "preview": False}


def test_a_client_sees_only_their_own_cases_and_no_staff_page(secure):
    acme = _client_user(secure, "acme-user", "Acme Clinic")
    beta = _client_user(secure, "beta-user", "Beta Ltd")
    cid, _ = _submit(acme)
    assert [c["id"] for c in acme.get("/api/portal/cases").json()] == [cid]
    assert beta.get("/api/portal/cases").json() == []
    for path in (f"/api/portal/cases/{cid}", f"/api/portal/cases/{cid}/report", f"/api/portal/cases/{cid}/report/pdf"):
        assert beta.get(path).status_code == 404, path                                  # same answer as "does not exist"
    assert beta.post(f"/api/portal/cases/{cid}/continue", json=WAIVER).status_code == 404
    assert beta.post(f"/api/portal/cases/{cid}/evidence", files=[("files", f) for f in sample_files("fake-invoice")]).status_code == 404
    for path in ("/api/incidents", "/api/services", f"/api/services/{cid}", "/api/stats", "/api/firm/escalations", "/api/firm/clients",
                 "/api/firm/metrics", "/api/agent/status", "/api/dashboard", "/api/simlab/scenarios"):
        r = acme.get(path)
        assert r.status_code == 403 and "client" in r.json()["detail"], path
    assert acme.post("/api/incidents", json={"title": "x y z"}).status_code == 403
    assert acme.put("/api/admin/autonomy", json={"mode": "tiered"}).status_code == 403
    assert acme.get("/api/auth/me").json()["user"]["role"] == "client"


def test_client_cannot_pick_another_customer_with_a_parameter(secure):
    acme = _client_user(secure, "acme-user", "Acme Clinic")
    beta = _client_user(secure, "beta-user", "Beta Ltd")
    cid, _ = _submit(acme)
    assert beta.get(f"/api/portal/cases/{cid}", params={"customer": "Acme Clinic"}).status_code == 404
    assert beta.get("/api/portal/cases", params={"customer": "Acme Clinic"}).json() == []


def test_report_reaches_the_client_when_the_firm_is_done(secure):
    acme = _client_user(secure, "acme-user", "Acme Clinic")
    make(secure, "lead", "approver")
    staff = login(secure, "lead")
    cid, _ = _submit(acme)
    acme.post(f"/api/portal/cases/{cid}/continue", json=WAIVER)
    svc = staff.get(f"/api/services/{cid}").json()
    for a in [a for a in svc["actions"] if a["status"] == "pending_approval"]:
        assert staff.post(f"/api/incidents/{svc['incident_id']}/actions/{a['id']}/approve", json={"approver": "lead", "note": "ok"}).status_code == 200
    assert staff.post(f"/api/services/{cid}/advance").status_code == 200
    case = acme.get(f"/api/portal/cases/{cid}").json()
    assert case["status"] == "completed_with_unresolved_risks" and case["report"]["available"] and case["protective_steps"]["applied"] == 7
    assert [s["state"] for s in case["stages"]] == ["done"] * 5 and case["headline"]
    html = acme.get(f"/api/portal/cases/{cid}/report")
    assert html.status_code == 200 and "Case agent briefing" in html.text
    pdf = acme.get(f"/api/portal/cases/{cid}/report/pdf")
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF")


def test_staff_can_preview_a_customer_and_must_name_one(client):
    assert client.get("/api/portal/cases").status_code == 422
    r = client.post("/api/portal/cases", params={"customer": "Acme Clinic"},
                    json={"service_type": "phishing", "request": "Please check this suspicious invoice email."})
    assert r.status_code == 201
    assert client.get("/api/portal/me", params={"customer": "Acme Clinic"}).json()["preview"] is True
    assert len(client.get("/api/portal/cases", params={"customer": "acme clinic"}).json()) == 1      # name match ignores case
    assert client.get("/api/portal/cases", params={"customer": "Other"}).json() == []


def test_client_role_ranks_below_every_staff_role():
    assert store.ROLES[0] == "client" and store.RANK["client"] < store.RANK["viewer"]


# ------------------------------------------------------------------ service timers
def _svc(created, status="in_progress"):
    return {"created_at": created, "status": status}


def _ev(ts, event, **detail):
    return {"ts": ts, "event": event, "detail": detail}


def test_clock_stops_while_waiting_on_the_customer():
    ev = [_ev("2026-01-01T10:00:05Z", "task_finished"),
          _ev("2026-01-01T10:01:00Z", "status_changed", from_status="in_progress", to_status="awaiting_evidence"),
          _ev("2026-01-01T10:31:00Z", "status_changed", from_status="awaiting_evidence", to_status="in_progress"),
          _ev("2026-01-01T10:35:00Z", "report_generated")]
    r = sla.compute(_svc("2026-01-01T10:00:00Z", "completed"), ev, sla.DEFAULTS)
    assert r["customer_wait_s"] == 1800 and r["elapsed_s"] == 2100 and r["firm_s"] == 300 and r["first_response_s"] == 5
    assert r["state"] == "met" and r["first_response_met"] is True and r["report_ready"] is True


def test_firm_approver_wait_counts_against_the_firm():
    ev = [_ev("2026-01-01T10:10:00Z", "status_changed", from_status="in_progress", to_status="awaiting_approval"),
          _ev("2026-01-01T15:10:00Z", "report_generated")]
    r = sla.compute(_svc("2026-01-01T10:00:00Z", "completed"), ev, {"first_response_s": 300, "report_s": 14400})
    assert r["approver_wait_s"] == 18000 and r["firm_s"] == 18600 and r["state"] == "breached"   # all 5h10m is firm time


def test_running_states():
    t0 = datetime(2026, 1, 1, 10, 0, 0, tzinfo=timezone.utc)
    tgt = {"first_response_s": 300, "report_s": 1000}
    svc = _svc("2026-01-01T10:00:00Z")
    assert sla.compute(svc, [], tgt, t0 + timedelta(seconds=500))["state"] == "on_track"
    assert sla.compute(svc, [], tgt, t0 + timedelta(seconds=800))["state"] == "at_risk"
    assert sla.compute(svc, [], tgt, t0 + timedelta(seconds=1200))["state"] == "breached"
    paused = [_ev("2026-01-01T10:01:00Z", "status_changed", from_status="in_progress", to_status="awaiting_evidence")]
    r = sla.compute(_svc("2026-01-01T10:00:00Z", "awaiting_evidence"), paused, tgt, t0 + timedelta(hours=9))
    assert r["state"] == "paused" and r["paused"] and r["firm_s"] == 60                    # nine hours of waiting do not count
    assert sla.human(45) == "45s" and sla.human(600) == "10 min" and sla.human(7200) == "2.0 h"


def test_sla_targets_are_admin_settings(client):
    assert client.get("/api/firm/sla").json()["targets"] == sla.DEFAULTS
    r = client.put("/api/admin/sla", json={"first_response_s": 60, "report_s": 600})
    assert r.json()["targets"] == {"first_response_s": 60, "report_s": 600}
    assert client.put("/api/admin/sla", json={"first_response_s": 0, "report_s": 600}).status_code == 422
    from app.security.middleware import needed_role
    assert needed_role("PUT", "/api/admin/sla") == "admin" and needed_role("GET", "/api/firm/clients") == "viewer"


# ------------------------------------------------------------------ escalations and clients (staff desk)
def _staff_case(client, customer, tiered=False):
    if tiered:
        client.put("/api/admin/autonomy", json={"mode": "tiered"})
    cid = client.post("/api/portal/cases", params={"customer": customer},
                      json={"service_type": "phishing", "request": "Please check this suspicious invoice email."}).json()["id"]
    client.post(f"/api/portal/cases/{cid}/evidence", params={"customer": customer}, files=[("files", f) for f in sample_files("fake-invoice")])
    client.post(f"/api/portal/cases/{cid}/continue", params={"customer": customer}, json=WAIVER)
    return cid


def test_escalation_queue_explains_why_a_person_is_needed(client):
    cid = _staff_case(client, "Acme Clinic")
    q = client.get("/api/firm/escalations").json()
    assert len(q) == 1 and q[0]["service_id"] == cid and q[0]["priority"] == "medium" and q[0]["customer"] == "Acme Clinic"
    assert [r["code"] for r in q[0]["reasons"]][0] == "approval" and len(q[0]["pending_actions"]) == 7
    assert all("Manual mode" in a["why_a_person"] for a in q[0]["pending_actions"]) and q[0]["agent_headline"]


def test_tiered_mode_shrinks_the_queue_to_the_real_judgment_calls(client):
    _staff_case(client, "Acme Clinic", tiered=True)
    q = client.get("/api/firm/escalations").json()
    assert len(q[0]["pending_actions"]) == 1
    only = q[0]["pending_actions"][0]
    assert only["template"] == "quarantine_file" and "C2" in only["why_a_person"] and only["risk"] == "medium"


def test_queue_is_empty_when_nothing_needs_a_person(client):
    assert client.get("/api/firm/escalations").json() == []


def test_firm_desk_lists_every_client(client):
    _staff_case(client, "Acme Clinic")
    client.post("/api/portal/cases", params={"customer": "Beta Ltd"}, json={"service_type": "phishing", "request": "Please check this link."})
    rows = {r["customer"]: r for r in client.get("/api/firm/clients").json()}
    assert set(rows) == {"Acme Clinic", "Beta Ltd"}
    assert rows["Acme Clinic"]["cases"] == 1 and rows["Acme Clinic"]["escalations"] == 1 and rows["Acme Clinic"]["open"] == 1
    assert rows["Beta Ltd"]["escalations"] == 0 and rows["Beta Ltd"]["completed"] == 0
    s = client.get("/api/firm/sla").json()
    assert s["cases"] == 2 and sum(s["states"].values()) == 2


def test_economics_labels_assumptions_and_free_cost():
    from app import economics
    from app.db import session
    with session() as conn:
        e = economics.compute(conn)
    assert e["cost_per_case"]["model_cash_cost_free_tier_usd"] == 0.0
    assert "assumption" in e["assumptions"]["note"].lower()
    assert e["throughput"]["manual_cases_per_person_per_day"] == 5.3


def test_webhook_is_off_by_default_and_restricted(monkeypatch):
    from app import notify
    monkeypatch.delenv("VERITRACE_WEBHOOK_URL", raising=False)
    assert notify.send("SVC-001", "Acme", "completed", "x") is False
    for bad in ("http://evil.example.com/x", "https://evil.example.com/x", "https://discord.com.evil.test/x", "file:///etc/passwd"):
        monkeypatch.setenv("VERITRACE_WEBHOOK_URL", bad)
        assert notify.url() is None
    monkeypatch.setenv("VERITRACE_WEBHOOK_URL", "https://hooks.slack.com/services/T/B/x")
    assert notify.url()
    assert notify.message("SVC-001", "Acme", "in_progress", "x") is None            # quiet statuses send nothing


def test_webhook_posts_only_short_status_text(monkeypatch):
    import http.server, json, threading
    from app import notify
    got = []

    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            got.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(204); self.end_headers()
        def log_message(self, *a): pass
    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setenv("VERITRACE_WEBHOOK_URL", f"http://127.0.0.1:{srv.server_port}/hook")
    assert notify.send("SVC-009", "Acme", "awaiting_approval", "2 actions waiting. " + "x" * 500, wait=True)
    srv.shutdown()
    assert got and "SVC-009" in got[0]["content"] and len(got[0]["content"]) < 300 and got[0]["content"] == got[0]["text"]

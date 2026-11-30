import sqlite3

from tests.test_security import PW, login, make, secure  # noqa: F401 (fixture)

BODY = {"name": "Dana", "contact": "dana@example.test", "kind": "signin",
        "message": "Our admin account logged in from two countries last night."}


def link(admin, org_label="Front desk"):
    r = admin.post("/api/admin/intake-links", json={"label": org_label})
    assert r.status_code == 201, r.text
    return r.json()["token"]


def admin_client(secure, org="default", name="boss"):
    make(secure, name, "admin", org)
    return login(secure, name)


def test_public_form_needs_no_sign_in_and_lands_in_inbox_only(secure):
    admin = admin_client(secure)
    tok = link(admin)
    anon = secure  # no cookie
    assert anon.get(f"/api/public/intake/{tok}").json()["label"] == "Front desk"
    r = anon.post(f"/api/public/intake/{tok}", json=BODY)
    assert r.status_code == 201 and r.json()["receipt"].startswith("RCPT-")
    assert admin.get("/api/services").json() == []              # nothing runs until a person accepts
    inbox = admin.get("/api/intake").json()
    assert len(inbox) == 1 and inbox[0]["status"] == "received" and inbox[0]["receipt"] is None


def test_receipt_is_not_leaked_to_staff_list_and_status_is_minimal(secure):
    admin = admin_client(secure)
    tok = link(admin)
    rc = secure.post(f"/api/public/intake/{tok}", json=BODY).json()["receipt"]
    st = secure.get(f"/api/public/status/{tok}/{rc}").json()
    assert set(st) == {"stage", "text"} and st["stage"] == "received"
    rid = admin.get("/api/intake").json()[0]["id"]
    admin.post(f"/api/intake/{rid}/accept", json={"service_type": "signin"})
    st = secure.get(f"/api/public/status/{tok}/{rc}").json()
    assert st["stage"] in ("working", "needs_evidence", "waiting_on_firm", "done")
    assert "SVC-" not in str(st) and "INC-" not in str(st)


def test_bad_tokens_and_receipts(secure):
    admin = admin_client(secure)
    tok = link(admin)
    assert secure.get("/api/public/intake/nope").status_code == 404
    assert secure.post("/api/public/intake/nope", json=BODY).status_code == 404
    assert secure.get(f"/api/public/status/{tok}/RCPT-0000000000000001").status_code == 404
    assert secure.get(f"/api/public/status/wrong/RCPT-0000000000000001").status_code == 404


def test_token_stored_hashed_and_disable_works(secure, tmp_path):
    admin = admin_client(secure)
    tok = link(admin)
    db = sqlite3.connect(tmp_path / "data" / "auth.db")
    hashes = [r[0] for r in db.execute("SELECT token_hash FROM intake_links")]
    assert tok not in hashes and all(len(h) == 64 for h in hashes)
    lid = admin.get("/api/admin/intake-links").json()[0]["id"]
    assert "token" not in admin.get("/api/admin/intake-links").json()[0]
    assert admin.post(f"/api/admin/intake-links/{lid}/disable").status_code == 200
    assert secure.get(f"/api/public/intake/{tok}").status_code == 404


def test_link_is_scoped_to_its_own_organisation(secure):
    a = admin_client(secure, "orga", "ann")
    b = admin_client(secure, "orgb", "bob")
    tok = link(a)
    rc = secure.post(f"/api/public/intake/{tok}", json=BODY).json()["receipt"]
    assert len(a.get("/api/intake").json()) == 1
    assert b.get("/api/intake").json() == []
    # a receipt from one organisation's link is not found through another organisation's link
    tok_b = link(b, "B desk")
    assert secure.get(f"/api/public/status/{tok_b}/{rc}").status_code == 404


def test_staff_and_admin_endpoints_need_the_right_role(secure):
    make(secure, "view", "viewer")
    make(secure, "ana", "analyst")
    v, a = login(secure, "view"), login(secure, "ana")
    assert secure.get("/api/intake").status_code == 401
    assert v.post("/api/admin/intake-links", json={"label": "x"}).status_code == 403
    assert a.post("/api/admin/intake-links", json={"label": "x"}).status_code == 403
    assert a.get("/api/admin/intake-links").status_code == 403
    assert v.post("/api/intake/REQ-0001/accept", json={"service_type": "signin"}).status_code == 403
    assert secure.post("/api/intake/REQ-0001/accept", json={"service_type": "signin"}).status_code == 401


def test_honeypot_validation_size_and_rate_limit(secure):
    admin = admin_client(secure)
    tok = link(admin)
    bot = secure.post(f"/api/public/intake/{tok}", json={**BODY, "website": "http://spam.test"})
    assert bot.status_code == 201 and admin.get("/api/intake").json() == []
    assert secure.post(f"/api/public/intake/{tok}", json={**BODY, "message": "short"}).status_code == 422
    assert secure.post(f"/api/public/intake/{tok}", json={**BODY, "kind": "ransom"}).status_code == 400
    big = secure.post(f"/api/public/intake/{tok}", content=b"x" * 20000, headers={"content-type": "application/json"})
    assert big.status_code == 413
    codes = [secure.post(f"/api/public/intake/{tok}", json=BODY).status_code for _ in range(6)]
    assert 429 in codes


def test_decline_and_double_decision(secure):
    admin = admin_client(secure)
    tok = link(admin)
    rc = secure.post(f"/api/public/intake/{tok}", json=BODY).json()["receipt"]
    rid = admin.get("/api/intake").json()[0]["id"]
    assert admin.post(f"/api/intake/{rid}/decline", json={"reason": "Out of scope for us."}).status_code == 200
    assert admin.post(f"/api/intake/{rid}/accept", json={"service_type": "signin"}).status_code == 409
    assert secure.get(f"/api/public/status/{tok}/{rc}").json()["stage"] == "declined"


def test_xss_text_is_stored_as_plain_text(secure):
    admin = admin_client(secure)
    tok = link(admin)
    secure.post(f"/api/public/intake/{tok}", json={**BODY, "message": "<script>alert(1)</script> please check"})
    assert admin.get("/api/intake").json()[0]["message"].startswith("<script>")  # stored verbatim; the UI renders text only


# ---------------- live feed
def feed_link(admin, label="IdP feed"):
    r = admin.post("/api/admin/intake-links", json={"label": label, "kind": "feed"})
    assert r.status_code == 201 and r.json()["kind"] == "feed"
    return r.json()["token"]


def rec(ts, user, ip, cc, dev, outcome="success", mfa="passed"):
    return {"timestamp": ts, "user": user, "src_ip": ip, "country": cc, "device": dev, "outcome": outcome, "mfa": mfa, "app": "mail"}


BASE = [rec(f"2026-11-{17 + i}T09:02:00Z", "user-9", "192.0.2.9", "IN", "laptop-9") for i in range(4)]
BAD = [rec("2026-11-22T09:10:00Z", "user-9", "192.0.2.9", "IN", "laptop-9"), rec("2026-11-22T09:30:00Z", "user-9", "203.0.113.9", "RO", "dev-x")]


def test_feed_batches_accumulate_and_alert_the_inbox_without_acting(secure):
    admin = admin_client(secure)
    ftok = feed_link(admin)
    r = secure.post(f"/api/public/feed/{ftok}", json={"records": BASE})
    assert r.status_code == 202 and r.json()["new_alerts"] == 0
    r = secure.post(f"/api/public/feed/{ftok}", json={"records": BAD})
    assert r.json()["new_alerts"] >= 1 and r.json()["batch"] == 2
    inc = r.json()["incident_id"]
    assert len(admin.get(f"/api/incidents/{inc}/evidence").json()) == 2
    assert admin.get(f"/api/incidents/{inc}/actions").json() == []          # a feed never proposes or runs actions
    inbox = admin.get("/api/intake").json()
    assert inbox[0]["link_label"].startswith("feed:") and inbox[0]["incident_id"] == inc
    again = secure.post(f"/api/public/feed/{ftok}", json={"records": BAD + [rec("2026-11-22T09:31:00Z", "user-9", "203.0.113.9", "RO", "dev-x")]})
    assert again.json()["new_alerts"] == 0                                    # the same finding does not alert twice
    got = admin.post(f"/api/intake/{inbox[0]['id']}/accept", json={"service_type": "signin"})
    assert got.status_code == 201
    assert admin.get(f"/api/services/{got.json()['service_id']}").json()["incident_id"] == inc


def test_feed_and_form_tokens_are_not_interchangeable(secure):
    admin = admin_client(secure)
    ftok, itok = feed_link(admin), link(admin)
    assert secure.post(f"/api/public/feed/{itok}", json={"records": BASE}).status_code == 404
    assert secure.get(f"/api/public/intake/{ftok}").status_code == 404
    assert secure.post(f"/api/public/feed/nope", json={"records": BASE}).status_code == 404


def test_feed_validation_and_hostile_values(secure):
    admin = admin_client(secure)
    ftok = feed_link(admin)
    assert secure.post(f"/api/public/feed/{ftok}", json={"records": []}).status_code == 422
    assert secure.post(f"/api/public/feed/{ftok}", json={"records": [{"user": "x"}]}).status_code == 400
    assert secure.post(f"/api/public/feed/{ftok}", json={"records": ["x"]}).status_code == 422
    evil = rec("2026-11-22T09:10:00Z", "=cmd|' /C calc'!A0", "192.0.2.9", "IN", "x,y\nz")
    r = secure.post(f"/api/public/feed/{ftok}", json={"records": [evil]})
    assert r.status_code == 202
    ev = admin.get(f"/api/incidents/{r.json()['incident_id']}/evidence").json()[0]
    assert ev["filename"].startswith("feed-batch-")


def test_feed_is_scoped_to_its_organisation_and_can_be_disabled(secure):
    a = admin_client(secure, "orga", "ann")
    b = admin_client(secure, "orgb", "bob")
    ftok = feed_link(a)
    secure.post(f"/api/public/feed/{ftok}", json={"records": BASE})
    assert len(a.get("/api/incidents").json()) == 1 and b.get("/api/incidents").json() == []
    lid = a.get("/api/admin/intake-links").json()[0]["id"]
    assert b.post(f"/api/admin/intake-links/{lid}/disable").status_code == 404   # another org cannot turn it off
    a.post(f"/api/admin/intake-links/{lid}/disable")
    assert secure.post(f"/api/public/feed/{ftok}", json={"records": BASE}).status_code == 404


# ---------------- merged with the file-triage service
def test_script_request_is_accepted_as_file_triage(secure):
    admin = admin_client(secure)
    tok = link(admin)
    secure.post(f"/api/public/intake/{tok}", json={**BODY, "kind": "script", "message": "A colleague sent us a PowerShell file to run."})
    rid = admin.get("/api/intake").json()[0]["id"]
    got = admin.post(f"/api/intake/{rid}/accept", json={"service_type": "script"})
    assert got.status_code == 201, got.text
    assert admin.get(f"/api/services/{got.json()['service_id']}").json()["service_type"] == "file_triage"


def test_demo_seed_runs_on_an_empty_directory(tmp_path, monkeypatch):
    monkeypatch.setenv("VERITRACE_DATA", str(tmp_path / "seed"))
    monkeypatch.setenv("VERITRACE_AUTH", "off")
    from app import seed_demo
    assert seed_demo.main() == 0
    assert seed_demo.main() == 1  # refuses to seed twice

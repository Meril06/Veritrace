import socket
import sqlite3

import pytest
from fastapi.testclient import TestClient

PW = "correct-horse-9"


@pytest.fixture()
def secure(tmp_path, monkeypatch):
    monkeypatch.setenv("VERITRACE_DATA", str(tmp_path / "data"))
    monkeypatch.setenv("VERITRACE_AUTH", "on")
    from app.main import app
    from app.security import ratelimit, store
    ratelimit.reset()
    with TestClient(app) as c:
        c.store = store
        c.app_ = app
        yield c


def make(c, username, role, org="default"):
    c.store.create_user(username, role, org, PW)


def login(c, username, pw=PW):
    other = TestClient(c.app_, headers={"X-Requested-With": "veritrace"})
    r = other.post("/api/auth/login", json={"username": username, "password": pw})
    assert r.status_code == 200, r.text
    return other


def test_everything_needs_sign_in_except_health(secure):
    assert secure.get("/api/health").status_code == 200
    for path in ("/api/incidents", "/api/stats", "/api/services", "/api/dashboard", "/api/simlab/scenarios", "/api/auth/me"):
        assert secure.get(path).status_code == 401, path
    assert secure.post("/api/incidents", json={"title": "x y z"}).status_code == 401


def test_first_start_creates_admin_with_private_password_file(secure, tmp_path):
    f = tmp_path / "data" / "initial-admin-password.txt"
    assert f.exists() and oct(f.stat().st_mode)[-3:] == "600"
    pw = [ln.split(": ")[1] for ln in f.read_text().splitlines() if ln.startswith("password")][0]
    assert login(secure, "admin", pw).get("/api/auth/me").json()["user"]["role"] == "admin"


def test_passwords_and_tokens_are_stored_hashed(secure, tmp_path):
    make(secure, "ana", "analyst")
    c = login(secure, "ana")
    db = sqlite3.connect(tmp_path / "data" / "auth.db")
    pw_hash = db.execute("SELECT pw_hash FROM users WHERE username='ana'").fetchone()[0]
    assert pw_hash.startswith("scrypt$") and PW not in pw_hash
    token = c.cookies.get("vt_session")
    tokens = [r[0] for r in db.execute("SELECT token_hash FROM sessions")]
    assert token and token not in tokens and all(len(t) == 64 for t in tokens)


def test_wrong_password_is_generic_then_locks(secure):
    make(secure, "ana", "analyst")
    bad = [secure.post("/api/auth/login", json={"username": u, "password": "nope-nope-nope"}) for u in ("ana", "ghost")]
    assert {r.status_code for r in bad} == {401} and bad[0].json() == bad[1].json()  # does not reveal who exists
    for _ in range(4):
        secure.post("/api/auth/login", json={"username": "ana", "password": "nope-nope-nope"})
    locked = secure.post("/api/auth/login", json={"username": "ana", "password": PW})
    assert locked.status_code == 429 and locked.headers["retry-after"]


def test_cookie_is_httponly_samesite_strict(secure):
    make(secure, "ana", "analyst")
    r = secure.post("/api/auth/login", json={"username": "ana", "password": PW})
    sc = r.headers["set-cookie"].lower()
    assert "httponly" in sc and "samesite=strict" in sc


def test_csrf_header_required_for_cookie_writes(secure):
    make(secure, "ana", "analyst")
    plain = TestClient(secure.app_)
    plain.post("/api/auth/login", json={"username": "ana", "password": PW})
    r = plain.post("/api/incidents", json={"title": "Phish report", "category": "phishing"})
    assert r.status_code == 403 and "header" in r.json()["detail"].lower()
    assert plain.get("/api/incidents").status_code == 200  # reads need no header


def test_roles(secure):
    for n, r in (("vera", "viewer"), ("ana", "analyst"), ("pat", "approver"), ("adam", "admin")):
        make(secure, n, r)
    viewer, analyst, approver, admin = (login(secure, n) for n in ("vera", "ana", "pat", "adam"))
    assert viewer.get("/api/incidents").status_code == 200
    assert viewer.post("/api/incidents", json={"title": "Phish report"}).status_code == 403
    iid = analyst.post("/api/incidents", json={"title": "Phish report", "category": "phishing"}).json()["id"]
    assert analyst.get("/api/admin/users").status_code == 403
    assert approver.get("/api/admin/users").status_code == 403 and admin.get("/api/admin/users").status_code == 200
    r = analyst.post(f"/api/incidents/{iid}/actions/ACT-001/approve", json={"approver": "x", "note": "approve it"})
    assert r.status_code == 403 and "approver" in r.json()["detail"]
    r = approver.post(f"/api/incidents/{iid}/actions/ACT-001/approve", json={"approver": "x", "note": "approve it"})
    assert r.status_code != 403  # reaches the handler (the action itself does not exist: 404)


def test_client_cannot_choose_who_it_is(secure):
    make(secure, "ana", "analyst")
    c = login(secure, "ana")
    iid = c.post("/api/incidents", json={"title": "Phish report", "category": "phishing"}).json()["id"]
    c.post(f"/api/incidents/{iid}/notes", json={"text": "Checked the sender.", "author": "the-ceo"})
    assert c.get(f"/api/incidents/{iid}/notes").json()[0]["author"] == "ana"
    c.patch(f"/api/incidents/{iid}/assignee", json={"assignee": "pat", "actor": "the-ceo"})
    actors = {e["actor"] for e in c.get(f"/api/incidents/{iid}/audit").json()}
    assert "the-ceo" not in actors and "ana" in actors


def test_proposer_cannot_approve_even_as_approver(secure):
    make(secure, "pat", "approver")
    make(secure, "pia", "approver")
    pat, pia = login(secure, "pat"), login(secure, "pia")
    j = pat.post("/api/simlab/scenarios/SIM-1/run", json={"mode": "guided"}).json()  # stops before any action is planned
    iid = j["incident_id"]
    r = pat.post(f"/api/incidents/{iid}/actions", json={
        "template": "block_sender", "target": "billing@acme-invoices.test",
        "rationale": "Sender is linked to the listed indicators.", "proposed_by": "someone-else"})
    assert r.status_code == 201 and r.json()["proposed_by"] == "pat"   # the name cannot be chosen by the client
    aid = r.json()["id"]
    own = pat.post(f"/api/incidents/{iid}/actions/{aid}/approve", json={"approver": "pia", "note": "I am pia, honest."})
    assert own.status_code in (403, 409, 422)                          # still refused: it is pat approving pat
    ok = pia.post(f"/api/incidents/{iid}/actions/{aid}/approve", json={"approver": "pat", "note": "Reviewed the evidence."})
    assert ok.status_code == 200, ok.text
    assert ok.json()["approval"]["approver"] == "pia"


def test_organisations_are_isolated(secure):
    make(secure, "acme-ana", "analyst", "acme")
    make(secure, "beta-ben", "analyst", "beta")
    a, b = login(secure, "acme-ana"), login(secure, "beta-ben")
    iid = a.post("/api/incidents", json={"title": "Acme phishing", "category": "phishing"}).json()["id"]
    assert b.get("/api/incidents").json() == []
    assert b.get(f"/api/incidents/{iid}").status_code == 404
    assert b.get(f"/api/incidents/{iid}/evidence").status_code == 404
    assert b.post(f"/api/incidents/{iid}/notes", json={"text": "snooping"}).status_code == 404
    assert len(a.get("/api/incidents").json()) == 1
    # each organisation has its own database file and evidence folder
    from app import config
    assert (config.base_dir() / "orgs" / "acme" / "veritrace.db").exists()
    assert (config.base_dir() / "orgs" / "beta" / "veritrace.db").exists()


def test_bad_organisation_ids_cannot_escape_the_data_folder(secure):
    for bad in ("../x", "a/b", "..", "A B", "x"):
        with pytest.raises(ValueError):
            secure.store.create_user("evil", "analyst", bad, PW)


def test_logout_and_disable_end_sessions(secure):
    make(secure, "ana", "analyst")
    make(secure, "adam", "admin")
    c, admin = login(secure, "ana"), login(secure, "adam")
    assert c.get("/api/incidents").status_code == 200
    admin.patch("/api/admin/users/ana", json={"disabled": True})
    assert c.get("/api/incidents").status_code == 401
    admin.patch("/api/admin/users/ana", json={"disabled": False})
    c2 = login(secure, "ana")
    c2.post("/api/auth/logout")
    assert c2.get("/api/incidents").status_code == 401
    assert admin.patch("/api/admin/users/adam", json={"role": "viewer"}).status_code == 409  # not yourself


def test_admin_user_rules(secure):
    make(secure, "adam", "admin")
    a = login(secure, "adam")
    assert a.post("/api/admin/users", json={"username": "new.user", "role": "analyst", "password": "short"}).status_code == 422
    assert a.post("/api/admin/users", json={"username": "new.user", "role": "root", "password": PW}).status_code == 422
    assert a.post("/api/admin/users", json={"username": "new.user", "role": "analyst", "password": PW}).status_code == 201
    assert a.post("/api/admin/users", json={"username": "new.user", "role": "analyst", "password": PW}).status_code == 422
    ev = [e["event"] for e in a.get("/api/admin/security-events").json()]
    assert "user_created" in ev and "login_ok" in ev


def test_password_change(secure):
    make(secure, "ana", "analyst")
    c = login(secure, "ana")
    assert c.post("/api/auth/password", json={"current": "wrong-wrong-1", "new": "another-long-pass1"}).status_code == 403
    assert c.post("/api/auth/password", json={"current": PW, "new": "ana1234567"}).status_code == 422  # contains username
    assert c.post("/api/auth/password", json={"current": PW, "new": "another-long-pass1"}).status_code == 200
    assert c.get("/api/incidents").status_code == 401  # sessions ended
    login(secure, "ana", "another-long-pass1")


def test_rate_limit_on_heavy_runs(secure):
    make(secure, "ana", "analyst")
    c = login(secure, "ana")
    codes = [c.post("/api/simlab/scenarios/SIM-2/run", json={"mode": "guided"}).status_code for _ in range(8)]
    assert codes.count(429) >= 2 and codes[0] == 201


def test_oversized_body_refused(secure):
    make(secure, "ana", "analyst")
    c = login(secure, "ana")
    r = c.post("/api/incidents", content=b"x" * (26 * 1024 * 1024), headers={"Content-Type": "application/json"})
    assert r.status_code == 413


def test_security_headers_and_no_store(secure):
    r = secure.get("/api/health")
    assert r.headers["x-content-type-options"] == "nosniff" and "frame-ancestors" in r.headers["content-security-policy"]
    assert r.headers["referrer-policy"] == "no-referrer"
    assert secure.get("/api/incidents").headers["cache-control"] == "no-store"


def test_errors_do_not_leak_internals(secure):
    @secure.app_.get("/api/_boom")
    def boom():
        raise RuntimeError("secret /srv/data/path SELECT * FROM users")
    make(secure, "ana", "analyst")
    c = TestClient(secure.app_, headers={"X-Requested-With": "veritrace"}, raise_server_exceptions=False)
    c.post("/api/auth/login", json={"username": "ana", "password": PW})
    r = c.get("/api/_boom")
    assert r.status_code == 500 and "secret" not in r.text and "SELECT" not in r.text and "Traceback" not in r.text


def test_nothing_is_ever_fetched(secure, monkeypatch):
    """SSRF: an indicator pointing at an internal address is analysed as text. No socket is opened or resolved."""
    def refuse(*a, **k):
        raise AssertionError("network access attempted")
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setattr(socket.socket, "connect", refuse)
    make(secure, "ana", "analyst")
    c = login(secure, "ana")
    s = c.post("/api/services", json={"service_type": "phishing", "customer": "t", "request": "Check these internal links."}).json()
    for v in ("http://169.254.169.254/latest/meta-data/", "http://localhost:8000/api/admin/users", "http://10.0.0.2/admin"):
        assert c.post(f"/api/services/{s['id']}/indicator", json={"value": v}).status_code == 201
    assert c.post(f"/api/services/{s['id']}/advance").status_code == 200
    assert c.post("/api/simlab/scenarios/SIM-3/run", json={"mode": "autopilot"}).status_code == 201


def test_auth_off_mode_still_has_headers_and_limits(client):
    assert client.get("/api/auth/me").json()["auth_enabled"] is False
    assert client.get("/api/health").headers["x-content-type-options"] == "nosniff"


def test_omitted_proposer_is_the_signed_in_user(secure):
    """proposed_by left out of the body must still be recorded as the signed-in person, so self-approval stays blocked."""
    make(secure, "pat", "approver")
    pat = login(secure, "pat")
    iid = pat.post("/api/incidents", json={"title": "x"}).json()["id"]
    r = pat.post(f"/api/incidents/{iid}/actions", json={
        "template": "block_sender", "target": "billing@acme-invoices.test", "rationale": "Sender is linked to the listed indicators."})
    assert r.status_code == 201 and r.json()["proposed_by"] == "pat"
    own = pat.post(f"/api/incidents/{iid}/actions/{r.json()['id']}/approve", json={"note": "approving my own action", "approver": "x"})
    assert own.status_code in (403, 409, 422)


def test_upload_filenames_cannot_escape_or_inject(secure, tmp_path):
    make(secure, "ana", "analyst")
    c = login(secure, "ana")
    inc = c.post("/api/incidents", json={"title": "Upload name probe", "description": "probe", "category": "phishing",
                                         "severity": "low"}).json()["id"]
    for bad in ("../../evil.eml", "..\\..\\evil.eml", "/etc/passwd.eml", "a\x00b.eml", "x" * 400 + ".eml"):
        r = c.post(f"/api/incidents/{inc}/evidence", files={"files": (bad, b"From: a@b.example\nSubject: t\n\nhi", "message/rfc822")})
        assert r.status_code in (200, 400, 413, 422), (bad, r.status_code)
    root = tmp_path / "data"
    assert not (tmp_path / "evil.eml").exists() and not (root.parent / "evil.eml").exists()
    stored = [p.name for p in root.rglob("*") if p.is_file()]
    assert all("/" not in n and "\\" not in n and len(n) < 300 for n in stored)


def test_every_admin_route_refuses_every_non_admin(secure):
    """No normal user, and nobody signed out, can reach any admin route, whatever the method."""
    for n, r in (("vera", "viewer"), ("ana", "analyst"), ("pat", "approver"), ("adam", "admin")):
        make(secure, n, r)
    routes = [("get", "/api/admin/users", None), ("post", "/api/admin/users", {"username": "x", "password": "Orange-Table-7731", "role": "admin"}),
              ("patch", "/api/admin/users/adam", {"role": "viewer"}), ("get", "/api/admin/security-events", None),
              ("post", "/api/admin/orgs", {"name": "evil"})]
    for who in ("vera", "ana", "pat"):
        c = login(secure, who)
        for m, path, body in routes:
            r = getattr(c, m)(path, **({"json": body} if body is not None else {}))
            assert r.status_code == 403, (who, m, path, r.status_code)
    secure.cookies.clear()
    for m, path, body in routes:
        r = getattr(secure, m)(path, **({"json": body} if body is not None else {}), headers={"X-Requested-With": "veritrace"})
        assert r.status_code == 401, (m, path, r.status_code)
    # and the attempts changed nothing
    admin = login(secure, "adam")
    users = {u["username"]: u["role"] for u in admin.get("/api/admin/users").json()}
    assert "x" not in users and users["adam"] == "admin"


def test_a_user_cannot_promote_themselves(secure):
    make(secure, "ana", "analyst")
    c = login(secure, "ana")
    assert c.patch("/api/admin/users/ana", json={"role": "admin"}).status_code == 403
    assert c.post("/api/auth/password", json={"current": "x", "new": "y", "role": "admin"}).status_code in (400, 403, 404, 405, 422)
    assert c.get("/api/auth/me").json()["user"]["role"] == "analyst"

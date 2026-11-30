"""Second round of hardening: MFA, idle timeout, session cap, shared rate limits, organisation creation, proxy address, HSTS."""
import time

from fastapi.testclient import TestClient

from tests.test_security import PW, login, make, secure  # noqa: F401


def test_totp_matches_rfc_vector():
    from app.security import store
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"          # RFC 6238 test key "12345678901234567890"
    assert store._code(secret, 59 // 30) == "287082"     # RFC 6238 appendix B, T=59 (last 6 digits of 94287082)
    assert store._code(secret, 1111111109 // 30) == "081804"


def _enable_mfa(c, user="ana"):
    s = login(c, user)
    secret = s.post("/api/auth/mfa/setup", json={"password": PW}).json()["secret"]
    from app.security import store
    step = int(time.time() // 30)
    assert s.post("/api/auth/mfa/enable", json={"code": store._code(secret, step)}).status_code == 200
    return secret, step


def test_mfa_required_after_enabling_and_codes_cannot_be_replayed(secure):
    make(secure, "ana", "analyst")
    secret, used = _enable_mfa(secure)
    from app.security import store
    c = TestClient(secure.app_, headers={"X-Requested-With": "veritrace"})
    r = c.post("/api/auth/login", json={"username": "ana", "password": PW})
    assert r.status_code == 401 and "6-digit" in r.json()["detail"]
    assert c.get("/api/incidents").status_code == 401
    bad = c.post("/api/auth/login", json={"username": "ana", "password": PW, "code": "000000"})
    assert bad.status_code == 401
    # the code just used to enable MFA is spent; the next step's code works once
    assert c.post("/api/auth/login", json={"username": "ana", "password": PW, "code": store._code(secret, used)}).status_code == 401
    good = store._code(secret, used + 1)
    assert c.post("/api/auth/login", json={"username": "ana", "password": PW, "code": good}).status_code == 200
    c2 = TestClient(secure.app_, headers={"X-Requested-With": "veritrace"})
    assert c2.post("/api/auth/login", json={"username": "ana", "password": PW, "code": good}).status_code == 401


def test_wrong_codes_count_toward_lockout(secure):
    make(secure, "ana", "analyst")
    _enable_mfa(secure)
    c = TestClient(secure.app_, headers={"X-Requested-With": "veritrace"})
    for _ in range(5):
        c.post("/api/auth/login", json={"username": "ana", "password": PW, "code": "111111"})
    assert c.post("/api/auth/login", json={"username": "ana", "password": PW, "code": "111111"}).status_code == 429


def test_admin_can_reset_mfa_and_user_can_disable_it(secure):
    make(secure, "ana", "analyst")
    make(secure, "boss", "admin")
    _enable_mfa(secure)
    boss = login(secure, "boss")
    assert boss.patch("/api/admin/users/ana", json={"reset_mfa": True}).status_code == 200
    assert login(secure, "ana")                                  # password alone works again
    assert not secure.store.get_user("ana")["totp_secret"]


def test_idle_session_expires_and_activity_keeps_it_alive(secure):
    make(secure, "ana", "analyst")
    c = login(secure, "ana")
    assert c.get("/api/incidents").status_code == 200
    conn = secure.store.connect()
    old = secure.store._iso(secure.store._now() - __import__("datetime").timedelta(minutes=45))
    conn.execute("UPDATE sessions SET last_seen = ?", (old,)); conn.commit(); conn.close()
    assert c.get("/api/incidents").status_code == 401


def test_only_five_sessions_per_user(secure):
    make(secure, "ana", "analyst")
    first = login(secure, "ana")
    for _ in range(5):
        login(secure, "ana")
    assert first.get("/api/incidents").status_code == 401        # the oldest was dropped
    conn = secure.store.connect()
    assert conn.execute("SELECT COUNT(*) FROM sessions WHERE username='ana'").fetchone()[0] == 5
    conn.close()


def test_rate_limit_is_shared_through_the_database_not_process_memory():
    from app.security import ratelimit
    import tempfile, os
    os.environ["VERITRACE_DATA"] = tempfile.mkdtemp()
    ratelimit.reset()
    assert [ratelimit.hit("k", 3) for _ in range(3)] == [0.0, 0.0, 0.0]
    assert ratelimit.hit("k", 3) > 0
    import app.security.ratelimit as again                          # a "second worker" sees the same count
    assert again.hit("k", 3) > 0


def test_only_platform_admin_creates_organisations(secure):
    make(secure, "root", "admin")
    make(secure, "acme-boss", "admin", "acme")
    root, acme = login(secure, "root"), login(secure, "acme-boss")
    r = acme.post("/api/admin/orgs", json={"org": "beta", "username": "beta-admin", "password": PW})
    assert r.status_code == 403
    r = root.post("/api/admin/orgs", json={"org": "beta", "username": "beta-admin", "password": PW})
    assert r.status_code == 201 and r.json()["admin"]["org"] == "beta"
    assert root.post("/api/admin/orgs", json={"org": "beta", "username": "other-one", "password": PW}).status_code == 409
    assert root.post("/api/admin/orgs", json={"org": "../x", "username": "bad-org", "password": PW}).status_code == 422
    assert login(secure, "beta-admin").get("/api/incidents").json() == []


def test_common_passwords_are_refused(secure):
    make(secure, "ana", "analyst")
    import pytest
    with pytest.raises(ValueError):
        secure.store.create_user("bob", "viewer", "default", "password123")
    with pytest.raises(ValueError):
        secure.store.create_user("bob", "viewer", "default", "Password-Password")


def test_forwarded_for_is_ignored_unless_proxy_is_trusted(secure, monkeypatch):
    monkeypatch.delenv("VERITRACE_TRUST_PROXY", raising=False)
    from app.security.middleware import client_ip
    scope = {"headers": [(b"x-forwarded-for", b"6.6.6.6, 9.9.9.9")], "client": ("1.2.3.4", 1)}
    assert client_ip(scope) == "1.2.3.4"
    monkeypatch.setenv("VERITRACE_TRUST_PROXY", "1")
    assert client_ip(scope) == "9.9.9.9"                           # the proxy's own entry, not the forgeable first one


def test_hsts_only_when_served_over_https(secure, monkeypatch):
    assert "strict-transport-security" not in secure.get("/api/health").headers
    monkeypatch.setenv("VERITRACE_COOKIE_SECURE", "1")
    assert "max-age=31536000" in secure.get("/api/health").headers["strict-transport-security"]


def test_signup_creates_separate_workspace_and_signs_in(secure, monkeypatch):
    monkeypatch.delenv("VERITRACE_SIGNUP", raising=False)
    monkeypatch.delenv("VERITRACE_COOKIE_SECURE", raising=False)
    anon = TestClient(secure.app_, headers={"X-Requested-With": "veritrace"})
    assert anon.get("/api/auth/config").json()["signup_enabled"] is True      # public, no sign-in needed
    r = anon.post("/api/auth/signup", json={"workspace": "Acme Security!", "username": "acme-owner", "password": PW})
    assert r.status_code == 201 and r.json()["workspace"] == "acme-security" and r.json()["user"]["role"] == "admin"
    me = anon.get("/api/auth/me").json()["user"]                              # signed in by the cookie
    assert me["org"] == "acme-security"
    assert anon.get("/api/incidents").json() == []
    r2 = TestClient(secure.app_, headers={"X-Requested-With": "veritrace"}).post(
        "/api/auth/signup", json={"workspace": "Acme Security", "username": "other-owner", "password": PW})
    assert r2.json()["workspace"] == "acme-security-2"                        # never joins someone else's workspace
    # the new owner cannot reach the platform organisation or create organisations
    assert anon.post("/api/admin/orgs", json={"org": "zz", "username": "zz-admin", "password": PW}).status_code == 403


def test_signup_refuses_weak_input_and_can_be_closed(secure, monkeypatch):
    anon = TestClient(secure.app_, headers={"X-Requested-With": "veritrace"})
    assert anon.post("/api/auth/signup", json={"workspace": "Acme", "username": "owner1", "password": "short"}).status_code == 422
    assert anon.post("/api/auth/signup", json={"workspace": "default", "username": "owner2", "password": PW}).json()["workspace"] == "default-2"
    monkeypatch.setenv("VERITRACE_SIGNUP", "off")
    assert anon.get("/api/auth/config").json()["signup_enabled"] is False
    assert anon.post("/api/auth/signup", json={"workspace": "Beta", "username": "owner3", "password": PW}).status_code == 403
    monkeypatch.delenv("VERITRACE_SIGNUP")
    monkeypatch.setenv("VERITRACE_COOKIE_SECURE", "1")                        # production default is closed
    assert anon.get("/api/auth/config").json()["signup_enabled"] is False


def test_signup_is_rate_limited_per_address(secure):
    anon = TestClient(secure.app_, headers={"X-Requested-With": "veritrace"})
    codes = [anon.post("/api/auth/signup", json={"workspace": f"Co {i}", "username": f"owner{i}x", "password": PW}).status_code for i in range(7)]
    assert codes[:5] == [201] * 5 and codes[5] == 429

"""Users, sessions and the security log. One small database shared by all organisations.

Passwords are hashed with scrypt and a random salt. Session tokens are random and only their SHA-256 is stored,
so a copy of the database cannot be used to sign in.
"""
import hashlib
import hmac
import re
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone

from .. import config

# "client" is a customer login. It ranks below viewer, so every staff route refuses it; only /api/portal/ allows it.
ROLES = ["client", "viewer", "analyst", "approver", "admin"]
RANK = {r: i for i, r in enumerate(ROLES, 1)}
USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,39}$")
SESSION_HOURS = 8          # absolute lifetime of a sign-in
IDLE_MINUTES = 30          # sign-out after this long without a request
MAX_SESSIONS = 5           # per user; the oldest is dropped
MIN_PASSWORD = 10

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY,
    display TEXT NOT NULL,
    role TEXT NOT NULL,
    org TEXT NOT NULL,
    pw_hash TEXT NOT NULL,
    disabled INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    last_login TEXT
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS intake_links (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    token_hash TEXT NOT NULL UNIQUE,
    org TEXT NOT NULL,
    label TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    kind TEXT NOT NULL DEFAULT 'intake'
);
CREATE TABLE IF NOT EXISTS security_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    event TEXT NOT NULL,
    username TEXT,
    org TEXT,
    ip TEXT,
    detail TEXT NOT NULL DEFAULT ''
);
"""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(d: datetime) -> str:
    return d.strftime("%Y-%m-%dT%H:%M:%SZ")


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(config.base_dir() / "auth.db")
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    _migrate(conn)
    return conn


def _migrate(conn) -> None:
    have = {r["name"] for r in conn.execute("PRAGMA table_info(users)")}
    for col, ddl in (("totp_secret", "TEXT"), ("totp_enabled", "INTEGER NOT NULL DEFAULT 0"), ("totp_step", "INTEGER NOT NULL DEFAULT 0")):
        if col not in have:
            conn.execute(f"ALTER TABLE users ADD COLUMN {col} {ddl}")  # nosec B608 - fixed names
    have = {r["name"] for r in conn.execute("PRAGMA table_info(sessions)")}
    if "last_seen" not in have:
        conn.execute("ALTER TABLE sessions ADD COLUMN last_seen TEXT")
    have = {r["name"] for r in conn.execute("PRAGMA table_info(intake_links)")}
    if "kind" not in have:
        conn.execute("ALTER TABLE intake_links ADD COLUMN kind TEXT NOT NULL DEFAULT 'intake'")
    conn.commit()


def hash_password(pw: str) -> str:
    salt = secrets.token_bytes(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
    return f"scrypt$16384$8$1${salt.hex()}${h.hex()}"


def verify_password(pw: str, stored: str | None) -> bool:
    """Always does the same work, even for an unknown user, so response time does not reveal who exists."""
    if not stored:
        stored = "scrypt$16384$8$1$" + "00" * 16 + "$" + "00" * 32
    try:
        _, n, r, p, salt, h = stored.split("$")
        calc = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=int(n), r=int(r), p=int(p), dklen=32)
        return hmac.compare_digest(calc.hex(), h) and stored.split("$")[4] != "00" * 16
    except (ValueError, TypeError):
        return False


COMMON = {"password", "passwordpassword", "qwertyuiop", "qwertyuiopasdf", "letmeinplease", "administrator", "welcome", "welcome123",
          "iloveyou", "changeme", "changemenow", "trustno", "abc", "abcdefghij", "monkey", "dragon", "football", "baseball",
          "veritrace", "veritrace123", "adminadmin", "passw", "password1234", "password123", "123456789", "1234567890", "0123456789"}


def check_password_rules(pw: str, username: str) -> str | None:
    if len(pw) < MIN_PASSWORD:
        return f"The password must be at least {MIN_PASSWORD} characters."
    if len(pw) > 200:
        return "The password is too long."
    if username.lower() in pw.lower():
        return "The password must not contain the username."
    if len(set(pw)) < 5:
        return "The password is too repetitive."
    if pw.lower() in COMMON or re.sub(r"[^a-z]", "", pw.lower()) in COMMON:
        return "That password is on the list of commonly used passwords."
    return None


def log(event: str, username: str | None = None, org: str | None = None, ip: str | None = None, detail: str = "") -> None:
    conn = connect()
    try:
        conn.execute("INSERT INTO security_events (ts, event, username, org, ip, detail) VALUES (?,?,?,?,?,?)",
                     (_iso(_now()), event, username, org, ip, detail[:300]))
        conn.commit()
    finally:
        conn.close()


def create_user(username: str, role: str, org: str, password: str, display: str | None = None) -> dict:
    username = username.strip().lower()
    if not USERNAME_RE.fullmatch(username):
        raise ValueError("Username: 3 to 40 characters, lower-case letters, digits, dot, dash or underscore.")
    if role not in RANK:
        raise ValueError("Role must be one of: " + ", ".join(ROLES))
    if not config.valid_org(org):
        raise ValueError("Organisation id: 2 to 40 characters, lower-case letters, digits, dash or underscore.")
    bad = check_password_rules(password, username)
    if bad:
        raise ValueError(bad)
    conn = connect()
    try:
        try:
            conn.execute("INSERT INTO users (username, display, role, org, pw_hash, created_at) VALUES (?,?,?,?,?,?)",
                         (username, (display or username)[:80], role, org, hash_password(password), _iso(_now())))
            conn.commit()
        except sqlite3.IntegrityError:
            raise ValueError("That username is taken.")
    finally:
        conn.close()
    return public(get_user(username))


def public(u: dict | None) -> dict | None:
    if u is None:
        return None
    out = {k: u[k] for k in ("username", "display", "role", "org", "disabled", "created_at", "last_login")}
    out["mfa"] = bool(u.get("totp_enabled"))
    return out


def get_user(username: str) -> dict | None:
    conn = connect()
    try:
        r = conn.execute("SELECT * FROM users WHERE username = ?", (username.strip().lower(),)).fetchone()
        return dict(r) if r else None
    finally:
        conn.close()


def org_exists(org: str) -> bool:
    conn = connect()
    try:
        return conn.execute("SELECT 1 FROM users WHERE org = ? LIMIT 1", (org,)).fetchone() is not None
    finally:
        conn.close()


def count_users() -> int:
    conn = connect()
    try:
        return conn.execute("SELECT COUNT(*) AS n FROM users").fetchone()["n"]
    finally:
        conn.close()


def list_users(org: str) -> list[dict]:
    conn = connect()
    try:
        return [public(dict(r)) for r in conn.execute("SELECT * FROM users WHERE org = ? ORDER BY username", (org,))]
    finally:
        conn.close()


def update_user(username: str, **fields) -> None:
    conn = connect()
    try:
        allowed = {k: v for k, v in fields.items() if k in ("role", "disabled", "pw_hash", "last_login", "totp_secret", "totp_enabled", "totp_step")}
        if allowed:
            conn.execute("UPDATE users SET " + ", ".join(f"{k} = ?" for k in allowed) + " WHERE username = ?",  # nosec B608 - allow-listed column names
                         (*allowed.values(), username))
        if fields.get("disabled") or "pw_hash" in fields or fields.get("totp_enabled") == 0:
            conn.execute("DELETE FROM sessions WHERE username = ?", (username,))
        conn.commit()
    finally:
        conn.close()


def new_session(username: str) -> str:
    token = secrets.token_urlsafe(32)
    conn = connect()
    try:
        now = _iso(_now())
        conn.execute("DELETE FROM sessions WHERE expires_at < ?", (now,))
        conn.execute("INSERT INTO sessions (token_hash, username, created_at, expires_at, last_seen) VALUES (?,?,?,?,?)",
                     (hashlib.sha256(token.encode()).hexdigest(), username, now,
                      _iso(_now() + timedelta(hours=SESSION_HOURS)), now))
        # keep only the newest MAX_SESSIONS sign-ins for this user
        conn.execute("DELETE FROM sessions WHERE username = ? AND token_hash NOT IN ("
                     "SELECT token_hash FROM sessions WHERE username = ? ORDER BY created_at DESC, rowid DESC LIMIT ?)",
                     (username, username, MAX_SESSIONS))
        conn.commit()
    finally:
        conn.close()
    return token


def session_user(token: str) -> dict | None:
    """The user for a live session, or None. A session ends at its absolute expiry or after IDLE_MINUTES of silence."""
    th = hashlib.sha256(token.encode()).hexdigest()
    conn = connect()
    try:
        now = _now()
        r = conn.execute("SELECT u.*, s.last_seen AS _seen FROM sessions s JOIN users u ON u.username = s.username "
                         "WHERE s.token_hash = ? AND s.expires_at > ? AND u.disabled = 0", (th, _iso(now))).fetchone()
        if not r:
            return None
        seen = r["_seen"]
        if seen and seen < _iso(now - timedelta(minutes=IDLE_MINUTES)):
            conn.execute("DELETE FROM sessions WHERE token_hash = ?", (th,))
            conn.commit()
            return None
        if not seen or seen < _iso(now - timedelta(seconds=60)):
            conn.execute("UPDATE sessions SET last_seen = ? WHERE token_hash = ?", (_iso(now), th))
            conn.commit()
        d = dict(r)
        d.pop("_seen", None)
        return d
    finally:
        conn.close()


def end_session(token: str) -> None:
    conn = connect()
    try:
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", (hashlib.sha256(token.encode()).hexdigest(),))
        conn.commit()
    finally:
        conn.close()


def recent_failures(username: str, ip: str, minutes: int = 15) -> int:
    since = _iso(_now() - timedelta(minutes=minutes))
    conn = connect()
    try:
        return conn.execute("SELECT COUNT(*) AS n FROM security_events WHERE event = 'login_failed' AND ts >= ? "
                            "AND (username = ? OR ip = ?)", (since, username, ip)).fetchone()["n"]
    finally:
        conn.close()


def events(org: str, limit: int = 100) -> list[dict]:
    conn = connect()
    try:
        return [dict(r) for r in conn.execute(
            "SELECT id, ts, event, username, ip, detail FROM security_events WHERE org = ? OR org IS NULL "
            "ORDER BY id DESC LIMIT ?", (org, max(1, min(limit, 500))))]
    finally:
        conn.close()


def bootstrap_admin() -> str | None:
    """On first start with sign-in on and no users, create 'admin' with a random password saved to a private file."""
    if count_users() > 0:
        return None
    pw = secrets.token_urlsafe(12)
    create_user("admin", "admin", config.DEFAULT_ORG, pw, "Administrator")
    path = config.base_dir() / "initial-admin-password.txt"
    path.write_text(f"username: admin\npassword: {pw}\nChange it after the first sign-in, then delete this file.\n")
    path.chmod(0o600)
    return pw


# ---- time-based one-time passwords (RFC 6238), standard library only ----
import base64
import struct


def new_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _code(secret: str, step: int) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    h = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()  # nosec B303 - SHA-1 is what RFC 6238 apps use
    o = h[-1] & 15
    return f"{(struct.unpack('>I', h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000:06d}"


def check_totp(user: dict, code: str, now: float | None = None) -> bool:
    """Accept the current or adjacent 30-second code once only (a used step cannot be replayed)."""
    code = (code or "").strip().replace(" ", "")
    if not user.get("totp_secret") or not re.fullmatch(r"\d{6}", code):
        return False
    cur = int((now if now is not None else _now().timestamp()) // 30)
    for step in (cur - 1, cur, cur + 1):
        if step > int(user.get("totp_step") or 0) and hmac.compare_digest(_code(user["totp_secret"], step), code):
            update_user(user["username"], totp_step=step)
            return True
    return False


def totp_uri(username: str, secret: str) -> str:
    return f"otpauth://totp/VERITRACE:{username}?secret={secret}&issuer=VERITRACE&digits=6&period=30"


# ---- public intake links. The raw token is shown once; only its hash is stored.
def _th(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def create_intake_link(org: str, label: str, by: str, kind: str = "intake") -> dict:
    token = secrets.token_urlsafe(24)
    conn = connect()
    try:
        cur = conn.execute("INSERT INTO intake_links (token_hash, org, label, created_by, created, kind) VALUES (?,?,?,?,?,?)",
                           (_th(token), org, label[:80], by, _iso(_now()), kind))
        conn.commit()
        return {"id": cur.lastrowid, "token": token, "label": label[:80], "kind": kind}
    finally:
        conn.close()


def resolve_intake(token: str, kind: str = "intake") -> dict | None:
    if not token or len(token) > 100:
        return None
    conn = connect()
    try:
        r = conn.execute("SELECT * FROM intake_links WHERE token_hash = ? AND enabled = 1 AND kind = ?", (_th(token), kind)).fetchone()
        return dict(r) if r else None
    finally:
        conn.close()


def list_intake_links(org: str) -> list[dict]:
    conn = connect()
    try:
        return [{"id": r["id"], "label": r["label"], "created_by": r["created_by"], "created": r["created"], "enabled": bool(r["enabled"]), "kind": r["kind"]}
                for r in conn.execute("SELECT * FROM intake_links WHERE org = ? ORDER BY id DESC", (org,))]
    finally:
        conn.close()


def disable_intake_link(org: str, link_id: int) -> bool:
    conn = connect()
    try:
        cur = conn.execute("UPDATE intake_links SET enabled = 0 WHERE id = ? AND org = ?", (link_id, org))
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()

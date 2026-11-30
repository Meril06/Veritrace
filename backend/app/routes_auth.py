"""Sign-in, sign-out, password change and user administration."""
import os

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, Field

from . import config
from .security import context, ratelimit, store
from .security.middleware import COOKIE, client_ip

router = APIRouter(prefix="/api")


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=60)
    password: str = Field(min_length=1, max_length=200)
    code: str | None = Field(default=None, max_length=12)


class SignupIn(BaseModel):
    workspace: str = Field(min_length=2, max_length=60)
    username: str = Field(min_length=1, max_length=60)
    display: str | None = Field(default=None, max_length=80)
    password: str = Field(min_length=1, max_length=200)


def signup_enabled() -> bool:
    """On by default for local use. Behind HTTPS (VERITRACE_COOKIE_SECURE=1) it stays off unless VERITRACE_SIGNUP=on."""
    v = os.environ.get("VERITRACE_SIGNUP", "").strip().lower()
    if v in ("on", "1", "true"):
        return True
    if v in ("off", "0", "false"):
        return False
    return os.environ.get("VERITRACE_COOKIE_SECURE", "").strip() != "1"


def _slug(name: str) -> str:
    import re as _re
    s = _re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:30].strip("-")
    return s if len(s) >= 2 else "workspace"


class PasswordIn(BaseModel):
    current: str = Field(min_length=1, max_length=200)
    new: str = Field(min_length=1, max_length=200)


class UserIn(BaseModel):
    username: str = Field(min_length=1, max_length=60)
    display: str | None = Field(default=None, max_length=80)
    role: str = Field(max_length=20)
    password: str = Field(min_length=1, max_length=200)


class UserPatch(BaseModel):
    role: str | None = Field(default=None, max_length=20)
    disabled: bool | None = None
    reset_mfa: bool | None = None


class MfaSetupIn(BaseModel):
    password: str = Field(min_length=1, max_length=200)


class MfaCodeIn(BaseModel):
    code: str = Field(min_length=6, max_length=12)
    password: str | None = Field(default=None, max_length=200)


class OrgIn(BaseModel):
    org: str = Field(min_length=2, max_length=40)
    username: str = Field(min_length=1, max_length=60)
    display: str | None = Field(default=None, max_length=80)
    password: str = Field(min_length=1, max_length=200)


def _ip(request: Request) -> str:
    return client_ip(request.scope)


def _me():
    u = context.current_user()
    if not u:
        raise HTTPException(status_code=400, detail="Sign-in is switched off (VERITRACE_AUTH=off), so there are no accounts.")
    return u


@router.post("/auth/login")
def login(body: LoginIn, request: Request, response: Response):
    if not context.auth_enabled():
        raise HTTPException(status_code=400, detail="Sign-in is switched off.")
    name, ip = body.username.strip().lower(), _ip(request)
    if store.recent_failures(name, ip) >= 5:
        store.log("login_locked", name, None, ip)
        raise HTTPException(status_code=429, detail="Too many failed attempts. Wait 15 minutes and try again.",
                            headers={"Retry-After": "900"})
    user = store.get_user(name)
    ok = store.verify_password(body.password, user["pw_hash"] if user else None)
    if not (ok and user and not user["disabled"]):
        store.log("login_failed", name, user["org"] if user else None, ip)
        raise HTTPException(status_code=401, detail="Wrong username or password.")
    if user.get("totp_enabled"):
        if not body.code:
            raise HTTPException(status_code=401, detail="Enter the 6-digit code from your authenticator app.")
        if not store.check_totp(user, body.code):
            store.log("login_failed", name, user["org"], ip, "wrong authenticator code")
            raise HTTPException(status_code=401, detail="Wrong username, password or code.")
    _start_session(user, ip, response)
    return {"user": store.public(user)}


def _start_session(user: dict, ip: str, response: Response) -> None:
    token = store.new_session(user["username"])
    store.update_user(user["username"], last_login=store._iso(store._now()))
    store.log("login_ok", user["username"], user["org"], ip)
    response.set_cookie(COOKIE, token, httponly=True, samesite="strict", path="/", max_age=store.SESSION_HOURS * 3600,
                        secure=os.environ.get("VERITRACE_COOKIE_SECURE", "").strip() == "1")


@router.get("/auth/config")
def auth_config():
    return {"auth_enabled": context.auth_enabled(), "signup_enabled": context.auth_enabled() and signup_enabled(),
            "min_password": store.MIN_PASSWORD}


@router.post("/auth/signup", status_code=201)
def signup(body: SignupIn, request: Request, response: Response):
    """Creates a new, separate workspace (organisation) and its first admin, then signs that person in."""
    if not context.auth_enabled():
        raise HTTPException(status_code=400, detail="Sign-in is switched off.")
    if not signup_enabled():
        raise HTTPException(status_code=403, detail="Sign-up is closed. Ask an administrator to create your account.")
    base = _slug(body.workspace)
    org = base
    for i in range(2, 50):
        if org != config.DEFAULT_ORG and not store.org_exists(org):
            break
        org = f"{base}-{i}"[:40]
    else:
        raise HTTPException(status_code=409, detail="Could not find a free workspace name. Try another.")
    try:
        user = store.create_user(body.username, "admin", org, body.password, body.display)
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))
    store.log("signup", user["username"], org, _ip(request), f"workspace {org}")
    _start_session(store.get_user(user["username"]), _ip(request), response)
    return {"user": user, "workspace": org}


@router.post("/auth/logout")
def logout(request: Request, response: Response):
    tok = request.cookies.get(COOKIE)
    if tok:
        store.end_session(tok)
    u = context.current_user()
    if u:
        store.log("logout", u["username"], u["org"], _ip(request))
    response.delete_cookie(COOKIE, path="/")
    return {"ok": True}


@router.get("/auth/me")
def me():
    if not context.auth_enabled():
        return {"auth_enabled": False, "user": {"username": "local", "display": "Local (sign-in off)", "role": "admin",
                                                "org": config.DEFAULT_ORG}}
    u = _me()
    return {"auth_enabled": True, "user": store.public(u)}


@router.post("/auth/password")
def change_password(body: PasswordIn, request: Request):
    u = _me()
    if not store.verify_password(body.current, u["pw_hash"]):
        store.log("password_change_failed", u["username"], u["org"], _ip(request))
        raise HTTPException(status_code=403, detail="The current password is wrong.")
    bad = store.check_password_rules(body.new, u["username"])
    if bad:
        raise HTTPException(status_code=422, detail=bad)
    store.update_user(u["username"], pw_hash=store.hash_password(body.new))
    store.log("password_changed", u["username"], u["org"], _ip(request))
    return {"ok": True, "detail": "Password changed. Other sessions were signed out; sign in again."}


@router.post("/auth/mfa/setup")
def mfa_setup(body: MfaSetupIn, request: Request):
    """Step 1: needs the password; returns a new secret that is not active until a code from it is confirmed."""
    u = _me()
    if u.get("totp_enabled"):
        raise HTTPException(status_code=409, detail="Two-step sign-in is already on. Turn it off first to set it up again.")
    if not store.verify_password(body.password, u["pw_hash"]):
        store.log("mfa_setup_failed", u["username"], u["org"], _ip(request))
        raise HTTPException(status_code=403, detail="The password is wrong.")
    secret = store.new_totp_secret()
    store.update_user(u["username"], totp_secret=secret, totp_step=0)
    return {"secret": secret, "uri": store.totp_uri(u["username"], secret)}


@router.post("/auth/mfa/enable")
def mfa_enable(body: MfaCodeIn, request: Request):
    u = _me()
    if u.get("totp_enabled") or not u.get("totp_secret"):
        raise HTTPException(status_code=409, detail="Start set-up first.")
    if not store.check_totp(u, body.code):
        raise HTTPException(status_code=422, detail="That code is wrong or expired. Try the next one.")
    store.update_user(u["username"], totp_enabled=1)
    store.log("mfa_enabled", u["username"], u["org"], _ip(request))
    return {"ok": True}


@router.post("/auth/mfa/disable")
def mfa_disable(body: MfaCodeIn, request: Request):
    u = _me()
    if not u.get("totp_enabled"):
        raise HTTPException(status_code=409, detail="Two-step sign-in is not on.")
    if not (body.password and store.verify_password(body.password, u["pw_hash"]) and store.check_totp(u, body.code)):
        store.log("mfa_disable_failed", u["username"], u["org"], _ip(request))
        raise HTTPException(status_code=403, detail="Password or code is wrong.")
    store.update_user(u["username"], totp_enabled=0, totp_secret=None, totp_step=0)
    store.log("mfa_disabled", u["username"], u["org"], _ip(request))
    return {"ok": True}


@router.post("/admin/orgs", status_code=201)
def create_org(body: OrgIn, request: Request):
    """Only an admin of the platform organisation can start a new organisation (with its first admin)."""
    admin = _me()
    if admin["org"] != config.DEFAULT_ORG:
        raise HTTPException(status_code=403, detail="Only platform administrators can create organisations.")
    org = body.org.strip().lower()
    if not config.valid_org(org):
        raise HTTPException(status_code=422, detail="Organisation id: 2 to 40 characters, lower-case letters, digits, dash or underscore.")
    if store.org_exists(org):
        raise HTTPException(status_code=409, detail="That organisation already exists.")
    try:
        created = store.create_user(body.username, "admin", org, body.password, body.display)
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))
    store.log("org_created", admin["username"], admin["org"], _ip(request), f"{org} with admin {created['username']}")
    return {"org": org, "admin": created}


@router.get("/admin/users")
def users():
    return store.list_users(_me()["org"])


@router.post("/admin/users", status_code=201)
def add_user(body: UserIn, request: Request):
    admin = _me()
    try:
        created = store.create_user(body.username, body.role, admin["org"], body.password, body.display)
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))
    store.log("user_created", admin["username"], admin["org"], _ip(request), f"{created['username']} as {created['role']}")
    return created


@router.patch("/admin/users/{username}")
def patch_user(username: str, body: UserPatch, request: Request):
    admin = _me()
    target = store.get_user(username)
    if not target or target["org"] != admin["org"]:
        raise HTTPException(status_code=404, detail="No such user in your organisation.")
    if target["username"] == admin["username"]:
        raise HTTPException(status_code=409, detail="You cannot change your own role or disable yourself.")
    fields = {}
    if body.role is not None:
        if body.role not in store.RANK:
            raise HTTPException(status_code=422, detail="Role must be one of: " + ", ".join(store.ROLES))
        fields["role"] = body.role
    if body.disabled is not None:
        fields["disabled"] = int(body.disabled)
    if body.reset_mfa:
        fields.update(totp_enabled=0, totp_secret=None, totp_step=0)
    store.update_user(target["username"], **fields)
    store.log("user_changed", admin["username"], admin["org"], _ip(request), f"{target['username']}: {fields}")
    return store.public(store.get_user(username))


@router.get("/admin/security-events")
def security_events(limit: int = 100):
    return store.events(_me()["org"], limit)

"""Who is making the current request. Set by the middleware, read by the audit ledger."""
import os
from contextvars import ContextVar

_USER: ContextVar[dict | None] = ContextVar("veritrace_user", default=None)
GENERIC_ACTORS = {"analyst", "customer", "approver", "analyst (system)"}


def auth_enabled() -> bool:
    return os.environ.get("VERITRACE_AUTH", "on").strip().lower() != "off"


def set_user(user: dict | None):
    return _USER.set(user)


def reset_user(token) -> None:
    _USER.reset(token)


def current_user() -> dict | None:
    return _USER.get()


def effective_actor(name: str) -> str:
    """With sign-in on, a generic actor name ('analyst', 'customer') in the ledger becomes the real username."""
    u = _USER.get()
    return u["username"] if u and name in GENERIC_ACTORS else name

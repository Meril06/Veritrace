"""Public customer intake (no sign-in, token link only), the staff inbox, and admin link management."""
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from . import config, customer_intake as ci, feed as feedmod
from .db import session
from .security import context, store

public = APIRouter(prefix="/api/public")
staff = APIRouter(prefix="/api")

NOT_FOUND = "This link is not valid."


class OrgScope:
    """Binds the request to the organisation that owns an intake link, and always releases it."""
    def __init__(self, token: str, kind: str = "intake"):
        self.link = store.resolve_intake(token, kind)
        if not self.link:
            raise HTTPException(status_code=404, detail=NOT_FOUND)

    def __enter__(self):
        self._t = config.set_org(self.link["org"])
        return self.link

    def __exit__(self, *a):
        config.reset_org(self._t)


class IntakeIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    contact: str = Field(min_length=3, max_length=120)
    kind: str = "unsure"
    message: str = Field(min_length=10, max_length=2000)
    website: str = Field(default="", max_length=200)  # honeypot: people leave it empty


@public.get("/intake/{token}")
def intake_info(token: str):
    with OrgScope(token) as link:
        return {"label": link["label"], "kinds": list(ci.KINDS)}


@public.post("/intake/{token}", status_code=201)
def intake_submit(token: str, body: IntakeIn):
    with OrgScope(token) as link:
        if body.website.strip():            # a bot filled the hidden field: pretend it worked, store nothing
            return {"receipt": "RCPT-0000000000000000"}
        try:
            with session() as conn:
                return ci.submit(conn, link["label"], body.name.strip(), body.contact.strip(), body.kind, body.message.strip())
        except ci.IntakeError as e:
            raise HTTPException(status_code=e.status, detail=str(e))


@public.get("/status/{token}/{receipt}")
def intake_status(token: str, receipt: str):
    with OrgScope(token):
        with session() as conn:
            r = ci.public_status(conn, receipt[:40])
    if not r:
        raise HTTPException(status_code=404, detail="No request with that receipt.")
    return r


class FeedIn(BaseModel):
    records: list[dict] = Field(min_length=1, max_length=feedmod.MAX_ROWS)


@public.post("/feed/{token}", status_code=202)
def feed_ingest(token: str, body: FeedIn):
    with OrgScope(token, "feed") as link:
        try:
            with session() as conn:
                return feedmod.ingest(conn, link, body.records)
        except feedmod.FeedError as e:
            raise HTTPException(status_code=e.status, detail=str(e))


# ---- staff
class AcceptIn(BaseModel):
    service_type: str


class DeclineIn(BaseModel):
    reason: str = Field(min_length=5, max_length=500)


def _actor() -> str:
    u = context.current_user()
    return (u or {}).get("username", "local")


def _run(fn):
    try:
        with session() as conn:
            return fn(conn)
    except ci.IntakeError as e:
        raise HTTPException(status_code=e.status, detail=str(e))


@staff.get("/intake")
def inbox():
    return _run(ci.inbox)


@staff.post("/intake/{rid}/accept", status_code=201)
def accept(rid: str, body: AcceptIn):
    return _run(lambda c: ci.accept(c, rid, body.service_type, _actor()))


@staff.post("/intake/{rid}/decline")
def decline(rid: str, body: DeclineIn):
    return _run(lambda c: ci.decline(c, rid, body.reason, _actor()))


# ---- admin (path starts with /api/admin/, so the middleware requires the admin role)
class LinkIn(BaseModel):
    label: str = Field(min_length=1, max_length=80)
    kind: str = Field(default="intake", pattern="^(intake|feed)$")


def _org() -> str:
    u = context.current_user()
    return (u or {}).get("org") or config.DEFAULT_ORG


@staff.get("/admin/intake-links")
def links():
    return store.list_intake_links(_org())


@staff.post("/admin/intake-links", status_code=201)
def new_link(body: LinkIn):
    out = store.create_intake_link(_org(), body.label.strip(), _actor(), body.kind)
    store.log("intake_link_created", _actor(), _org(), None, f"id {out['id']} {body.kind}")
    return out


@staff.post("/admin/intake-links/{lid}/disable")
def off_link(lid: int):
    if not store.disable_intake_link(_org(), lid):
        raise HTTPException(status_code=404, detail="No such link.")
    store.log("intake_link_disabled", _actor(), _org(), None, f"id {lid}")
    return {"id": lid, "enabled": False}

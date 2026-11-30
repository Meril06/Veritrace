"""Customer portal endpoints. A `client` user sees only their own customer's cases. Staff can preview a customer
by passing ?customer=NAME (read and act as that customer)."""
from typing import List

from fastapi import APIRouter, File, HTTPException, Query, Response, UploadFile
from pydantic import BaseModel, Field

from . import config, portal, weekly
from .db import session
from .security import context
from .service import manager, report

router = APIRouter(prefix="/api/portal")


def _who(customer: str | None) -> tuple[str, str, bool]:
    """(customer name, actor name, is_preview)"""
    u = context.current_user()
    if u and u["role"] == "client":
        return (u.get("display") or u["username"]).strip(), u["username"], False
    if customer and customer.strip():
        return customer.strip(), (u["username"] if u else "customer"), True
    raise HTTPException(status_code=422, detail="Say which customer to open, for example ?customer=Acme Clinic.")


def _run(fn):
    with session() as conn:
        try:
            return fn(conn)
        except manager.ServiceError as e:
            raise HTTPException(status_code=e.status, detail=str(e))


class CaseIn(BaseModel):
    service_type: str
    request: str = Field(min_length=5, max_length=2000)
    title: str | None = Field(default=None, max_length=200)


class ContinueIn(BaseModel):
    reason: str = Field(min_length=20, max_length=1000)


@router.get("/me")
def me(customer: str | None = Query(default=None)):
    name, actor, preview = _who(customer)
    return {"customer": name, "username": actor, "preview": preview}


@router.get("/cases")
def cases(customer: str | None = Query(default=None)):
    name, _, _ = _who(customer)
    return _run(lambda c: portal.list_cases(c, name))


@router.post("/cases", status_code=201)
def create_case(body: CaseIn, customer: str | None = Query(default=None)):
    name, _, _ = _who(customer)
    return _run(lambda c: portal.create_case(c, name, body.service_type, body.request, body.title))


@router.get("/cases/{service_id}")
def get_case(service_id: str, customer: str | None = Query(default=None)):
    name, _, _ = _who(customer)
    return _run(lambda c: portal.view(c, portal.own(c, service_id, name)))


@router.post("/cases/{service_id}/evidence")
async def add_evidence(service_id: str, files: List[UploadFile] = File(...), customer: str | None = Query(default=None)):
    name, _, _ = _who(customer)
    payloads = [(f.filename or "", await f.read(config.MAX_UPLOAD_BYTES + 1)) for f in files]
    return _run(lambda c: portal.add_evidence(c, service_id, name, payloads))


@router.post("/cases/{service_id}/continue")
def continue_without(service_id: str, body: ContinueIn, customer: str | None = Query(default=None)):
    name, actor, _ = _who(customer)
    return _run(lambda c: portal.continue_without(c, service_id, name, actor, body.reason))


def _report(service_id: str, customer: str | None) -> dict:
    name, _, _ = _who(customer)

    def go(c):
        portal.own(c, service_id, name)
        row = report.fetch(c, service_id, None)
        if not row:
            raise manager.ServiceError("The report is not ready yet.", 404)
        return dict(row)
    return _run(go)


@router.get("/cases/{service_id}/report")
def report_html(service_id: str, customer: str | None = Query(default=None)):
    return Response(_report(service_id, customer)["html"], media_type="text/html")


@router.get("/cases/{service_id}/report/pdf")
def report_pdf(service_id: str, customer: str | None = Query(default=None)):
    row = _report(service_id, customer)
    return Response(row["pdf"], media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{service_id}-report-v{row["version"]}.pdf"'})


@router.get("/weekly")
def my_weekly(customer: str | None = Query(default=None), days: int = 7):
    name, _actor, _preview = _who(customer)
    return _run(lambda c: weekly.build(c, name, days))

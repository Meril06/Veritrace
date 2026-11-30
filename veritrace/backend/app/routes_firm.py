"""Firm-level settings and numbers: the autonomy mode (admin only to change) and the human-touch metrics."""
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from . import autonomy, daysim, economics, firmdesk, metrics, sla, weekly
from .service import pricing
from .db import session
from .security import context

router = APIRouter(prefix="/api")


class ModeBody(BaseModel):
    mode: str


@router.get("/firm/autonomy")
def get_autonomy():
    with session() as conn:
        return autonomy.settings(conn)


@router.put("/admin/autonomy")
def put_autonomy(body: ModeBody):
    u = context.current_user()
    with session() as conn:
        try:
            autonomy.set_mode(conn, body.mode, u["username"] if u else "admin")
        except ValueError as e:
            raise HTTPException(status_code=422, detail=str(e))
        return autonomy.settings(conn)


@router.get("/firm/metrics")
def firm_metrics():
    with session() as conn:
        return metrics.firm_metrics(conn)


class SlaBody(BaseModel):
    first_response_s: int = Field(ge=1, le=86400)
    report_s: int = Field(ge=1, le=2592000)


@router.get("/firm/escalations")
def escalations():
    with session() as conn:
        return firmdesk.queue(conn)


@router.get("/firm/clients")
def firm_clients():
    with session() as conn:
        return firmdesk.clients(conn)


@router.get("/firm/sla")
def firm_sla():
    with session() as conn:
        return firmdesk.sla_summary(conn)


@router.put("/admin/sla")
def put_sla(body: SlaBody):
    u = context.current_user()
    with session() as conn:
        sla.set_targets(conn, body.first_response_s, body.report_s, u["username"] if u else "admin")
        return firmdesk.sla_summary(conn)


@router.get("/firm/economics")
def firm_economics():
    with session() as conn:
        return {**economics.compute(conn), "price_list": pricing.PRICE_LIST, "price_note": pricing.NOTE, "currency": pricing.CURRENCY}


@router.post("/firm/simulate-day", status_code=201)
def simulate_day():
    """Run twenty synthetic requests through the real pipeline. Analyst or above."""
    with session() as conn:
        return daysim.run(conn)


@router.get("/firm/clients/{customer}/weekly")
def client_weekly(customer: str, days: int = 7):
    with session() as conn:
        return weekly.build(conn, customer, days)


@router.get("/firm/waivers")
def firm_waivers():
    with session() as conn:
        return firmdesk.waivers(conn)

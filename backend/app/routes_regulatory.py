"""Regulatory filing endpoints: classify, approve, record submission, clocks, evidence pack."""
from typing import Literal

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .db import session
from .regulatory import engine
from .routes_incidents import get_incident_or_404

router = APIRouter(prefix="/api/incidents/{incident_id}/regulatory")
firm = APIRouter(prefix="/api/regulatory")


class ClassifyIn(BaseModel):
    actor: str = Field(default="analyst", max_length=60)
    personal_data: Literal["yes", "no", "unknown"] | None = None
    noticed_at: str | None = Field(default=None, max_length=30)
    org_name: str | None = Field(default=None, max_length=200)
    contact_name: str | None = Field(default=None, max_length=120)
    contact_email: str | None = Field(default=None, max_length=200)
    contact_phone: str | None = Field(default=None, max_length=40)
    extent: str | None = Field(default=None, max_length=1000)
    impact: str | None = Field(default=None, max_length=1000)


class ApproveIn(BaseModel):
    approver: str = Field(min_length=1, max_length=60)
    note: str = Field(min_length=10, max_length=1000)
    file: list[Literal["cert_in", "dpdp_board", "dpdp_principals"]] = []


class SubmitIn(BaseModel):
    approver: str = Field(min_length=1, max_length=60)  # the middleware fills this with the signed-in person
    reference: str = Field(min_length=3, max_length=120)
    note: str = Field(default="", max_length=500)
    acknowledge_open_fields: bool = False


def _run(incident_id: str, fn):
    refusal = None
    with session() as conn:
        get_incident_or_404(conn, incident_id)
        try:
            return fn(conn)
        except engine.RegError as e:
            refusal = e
            conn.rollback()
    raise HTTPException(status_code=refusal.status, detail=str(refusal))


@router.get("")
def get(incident_id: str):
    return _run(incident_id, lambda c: engine.get(c, incident_id))


@router.post("/classify")
def classify(incident_id: str, body: ClassifyIn):
    inputs = body.model_dump(exclude={"actor"})
    return _run(incident_id, lambda c: engine.classify(c, incident_id, inputs, body.actor))


@router.post("/approve")
def approve(incident_id: str, body: ApproveIn):
    return _run(incident_id, lambda c: engine.approve(c, incident_id, body.approver, body.note.strip(), body.file))


@router.post("/filings/{kind}/submitted")
def submitted(incident_id: str, kind: Literal["cert_in", "dpdp_board", "dpdp_principals"], body: SubmitIn):
    return _run(incident_id, lambda c: engine.submit(c, incident_id, kind, body.approver, body.reference.strip(),
                                                      body.note.strip(), body.acknowledge_open_fields))


@router.get("/pack")
def pack(incident_id: str):
    return _run(incident_id, lambda c: engine.pack(c, incident_id))


@firm.get("/clocks")
def clocks():
    with session() as conn:
        return engine.firm_clocks(conn)

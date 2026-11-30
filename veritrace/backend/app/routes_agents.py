"""Model-assisted agents: intake, customer explanation, reviewer. Each works without a model."""
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from . import llm, llm_agents
from .db import session
from .routes_incidents import get_incident_or_404
from .service import manager

router = APIRouter(prefix="/api")


class TriageIn(BaseModel):
    request: str = Field(min_length=5, max_length=2000)
    files: list[str] = Field(default_factory=list, max_length=10)


@router.get("/agents/status")
def agents_status():
    return {"model_on": llm.available(), "provider": llm.provider(), "model": llm.model_name() if llm.available() else None}


@router.post("/agents/triage")
def agents_triage(body: TriageIn):
    return llm_agents.triage(body.request.strip(), body.files)


@router.post("/services/{service_id}/explanation")
def agents_explanation(service_id: str):
    with session() as conn:
        try:
            return llm_agents.customer_explanation(conn, service_id)
        except manager.ServiceError as e:
            raise HTTPException(status_code=e.status, detail=str(e))


@router.post("/incidents/{incident_id}/reviewer-challenges")
def agents_review(incident_id: str):
    with session() as conn:
        get_incident_or_404(conn, incident_id)
        return llm_agents.review(conn, incident_id)

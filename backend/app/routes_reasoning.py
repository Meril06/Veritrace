"""Reasoning endpoints: run, read the latest run, list versions, check and list claims."""
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from . import ai_brief
from .db import session
from .reasoning import engine
from .response import graph_actions
from .routes_incidents import get_incident_or_404

router = APIRouter(prefix="/api/incidents/{incident_id}")


class ClaimIn(BaseModel):
    text: str = Field(min_length=3, max_length=1000)


@router.post("/reason")
def reason(incident_id: str):
    with session() as conn:
        get_incident_or_404(conn, incident_id)
        try:
            return engine.run_reasoning(conn, incident_id)
        except engine.NotReady as e:
            raise HTTPException(status_code=409, detail=str(e))


@router.get("/reasoning")
def reasoning(incident_id: str):
    with session() as conn:
        get_incident_or_404(conn, incident_id)
        return engine.latest(conn, incident_id) or {"version": None}


@router.get("/reasoning/versions")
def reasoning_versions(incident_id: str):
    with session() as conn:
        get_incident_or_404(conn, incident_id)
        return engine.versions(conn, incident_id)


@router.post("/claims", status_code=201)
def post_claim(incident_id: str, body: ClaimIn):
    with session() as conn:
        get_incident_or_404(conn, incident_id)
        try:
            return engine.add_claim(conn, incident_id, body.text.strip())
        except engine.NotReady as e:
            raise HTTPException(status_code=409, detail=str(e))


@router.get("/claims")
def get_claims(incident_id: str):
    with session() as conn:
        get_incident_or_404(conn, incident_id)
        return engine.list_claims(conn, incident_id)


@router.get("/graph")
def graph(incident_id: str):
    """The latest reasoning graph with response actions and their verification results added."""
    with session() as conn:
        get_incident_or_404(conn, incident_id)
        run = engine.latest(conn, incident_id)
        if not run:
            raise HTTPException(status_code=409, detail="Run reasoning first: there is no graph yet.")
        return {"version": run["version"], "stale": run["stale"],
                **graph_actions.augment(conn, incident_id, run["payload"]["graph"])}


@router.get("/ai-brief/status")
def ai_brief_status(incident_id: str):
    return {"available": ai_brief.available()}


@router.post("/ai-brief")
def ai_brief_run(incident_id: str):
    with session() as conn:
        get_incident_or_404(conn, incident_id)
        return ai_brief.brief(conn, incident_id)

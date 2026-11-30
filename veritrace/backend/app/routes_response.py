"""Response endpoints: templates, actions and their lifecycle, sandbox state, proof, replay."""
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .db import session
from .response import engine, replay, sandbox
from .routes_incidents import get_incident_or_404

router = APIRouter(prefix="/api/incidents/{incident_id}")


class ProposeIn(BaseModel):
    template: str
    target: str = Field(min_length=1, max_length=200)
    rationale: str = Field(min_length=10, max_length=1000)
    proposed_by: str = Field(default="analyst", min_length=1, max_length=60)


class DecideIn(BaseModel):
    approver: str = Field(min_length=1, max_length=60)
    note: str = Field(default="", max_length=500)
    override_reason: str = Field(default="", max_length=1000)


class RollbackIn(BaseModel):
    actor: str = Field(min_length=1, max_length=60)
    reason: str = Field(min_length=5, max_length=500)


def _run(incident_id: str, fn):
    """Run fn(conn) in one transaction. A refused action still commits its audit record,
    and only then is the error returned to the caller."""
    refusal = None
    with session() as conn:
        get_incident_or_404(conn, incident_id)
        try:
            result = fn(conn)
        except engine.ActionError as e:
            refusal = e
    if refusal:
        raise HTTPException(status_code=refusal.status, detail=str(refusal))
    return result


@router.get("/response/checklist")
def checklist(incident_id: str):
    from .response import checklist as cl
    with session() as conn:
        return cl.build(conn, incident_id)


@router.get("/response/templates")
def templates(incident_id: str):
    with session() as conn:
        get_incident_or_404(conn, incident_id)
        return engine.templates_for(conn, incident_id)


@router.get("/actions")
def actions(incident_id: str):
    with session() as conn:
        get_incident_or_404(conn, incident_id)
        return engine.list_actions(conn, incident_id)


@router.post("/actions", status_code=201)
def propose(incident_id: str, body: ProposeIn):
    return _run(incident_id, lambda conn: engine.propose(conn, incident_id, body.template, body.target, body.rationale.strip(),
                                            body.proposed_by.strip()))


@router.get("/actions/{action_id}")
def action(incident_id: str, action_id: str):
    return _run(incident_id, lambda conn: engine.get(conn, incident_id, action_id))


@router.post("/actions/{action_id}/approve")
def approve(incident_id: str, action_id: str, body: DecideIn):
    return _run(incident_id, lambda conn: engine.approve(conn, incident_id, action_id, body.approver, body.note.strip(),
                                            body.override_reason))


@router.post("/actions/{action_id}/reject")
def reject(incident_id: str, action_id: str, body: DecideIn):
    return _run(incident_id, lambda conn: engine.reject(conn, incident_id, action_id, body.approver, body.note.strip()))


@router.post("/actions/{action_id}/execute")
def execute(incident_id: str, action_id: str):
    return _run(incident_id, lambda conn: engine.execute(conn, incident_id, action_id))


@router.post("/actions/{action_id}/verify")
def verify(incident_id: str, action_id: str):
    return _run(incident_id, lambda conn: engine.verify(conn, incident_id, action_id))


@router.post("/actions/{action_id}/rollback")
def rollback(incident_id: str, action_id: str, body: RollbackIn):
    return _run(incident_id, lambda conn: engine.rollback(conn, incident_id, action_id, body.actor, body.reason))


@router.get("/actions/{action_id}/proof")
def proof(incident_id: str, action_id: str):
    return _run(incident_id, lambda conn: engine.proof(conn, incident_id, action_id))


@router.get("/sandbox")
def sandbox_state(incident_id: str):
    with session() as conn:
        get_incident_or_404(conn, incident_id)
        return sandbox.state(conn, incident_id)


@router.get("/replay")
def get_replay(incident_id: str):
    with session() as conn:
        get_incident_or_404(conn, incident_id)
        return replay.build(conn, incident_id)

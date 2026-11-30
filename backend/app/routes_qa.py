"""QA endpoints: run the gate, read it, disclose a limitation, revise a claim."""
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .db import session
from .qa import gate
from .reasoning import engine
from .routes_incidents import get_incident_or_404

router = APIRouter(prefix="/api/incidents/{incident_id}")


class AckIn(BaseModel):
    target: str = Field(min_length=1, max_length=100)
    kind: str = Field(min_length=1, max_length=40)
    note: str = Field(min_length=1, max_length=1000)
    actor: str = Field(default="analyst", min_length=1, max_length=60)


class ReviseIn(BaseModel):
    text: str | None = Field(default=None, max_length=1000)
    actor: str = Field(default="analyst", min_length=1, max_length=60)


def _run(incident_id: str, fn):
    err = None
    with session() as conn:
        get_incident_or_404(conn, incident_id)
        try:
            result = fn(conn)
        except gate.QAError as e:
            err = (e.status, str(e))
        except engine.NotReady as e:
            err = (409, str(e))
        except ValueError as e:
            err = (422, str(e))
    if err:
        raise HTTPException(status_code=err[0], detail=err[1])
    return result


@router.post("/review")
def run_review(incident_id: str):
    return _run(incident_id, lambda conn: gate.run_review(conn, incident_id))


@router.get("/review")
def get_review(incident_id: str):
    return _run(incident_id, lambda conn: gate.latest(conn, incident_id))


@router.post("/review/acknowledge", status_code=201)
def acknowledge(incident_id: str, body: AckIn):
    return _run(incident_id, lambda conn: gate.acknowledge(conn, incident_id, body.target, body.kind, body.note,
                                                            body.actor))


@router.post("/claims/{claim_id}/revise")
def revise(incident_id: str, claim_id: str, body: ReviseIn):
    return _run(incident_id, lambda conn: engine.revise_claim(conn, incident_id, claim_id, body.text, body.actor))

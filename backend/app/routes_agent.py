"""Agent endpoints: status, run on a case, read runs and traces."""
from fastapi import APIRouter, HTTPException

from .agent import runner
from .db import session
from .routes_incidents import get_incident_or_404

router = APIRouter(prefix="/api")


@router.get("/agent/status")
def agent_status():
    return runner.status()


@router.post("/incidents/{incident_id}/agent/run", status_code=201)
def agent_run(incident_id: str):
    with session() as conn:
        get_incident_or_404(conn, incident_id)
        return runner.run(conn, incident_id)


@router.get("/incidents/{incident_id}/agent/runs")
def agent_runs(incident_id: str):
    with session() as conn:
        get_incident_or_404(conn, incident_id)
        return runner.list_runs(conn, incident_id)


@router.get("/agent/runs/{run_id}")
def agent_run_get(run_id: str):
    with session() as conn:
        r = runner.get_run(conn, run_id)
        if not r:
            raise HTTPException(status_code=404, detail="No such agent run.")
        return r


@router.get("/services/{service_id}/agent")
def service_agent(service_id: str):
    from .service import manager
    with session() as conn:
        try:
            svc = manager._svc(conn, service_id)
        except manager.ServiceError as e:
            raise HTTPException(status_code=e.status, detail=str(e))
        from . import autonomy, metrics
        return {"status": runner.status(), "run": runner.latest_for_service(conn, service_id, svc["incident_id"]),
                "touches": metrics.case_touches(conn, svc["incident_id"], bool(svc.get("waiver"))),
                "autonomy_mode": autonomy.get_mode(conn)}

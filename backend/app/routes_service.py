"""Service endpoints: catalogue, request, run, status, evidence waiver."""
from fastapi import APIRouter, HTTPException, Response
from pydantic import BaseModel, Field

from . import indicators
from .db import session
from .service import agents, catalogue, history, manager, report

router = APIRouter(prefix="/api")


class FaultIn(BaseModel):
    kind: str
    task: str | None = None
    times: int = Field(default=1, ge=1, le=5)
    analyzer: str | None = None


class ServiceIn(BaseModel):
    service_type: str
    customer: str = Field(min_length=1, max_length=80)
    request: str = Field(min_length=5, max_length=2000)
    incident_id: str | None = None
    title: str | None = Field(default=None, max_length=200)
    simulate_failure: FaultIn | None = None
    incident_date: str | None = Field(default=None, max_length=40)
    affected_asset: str | None = Field(default=None, max_length=200)
    context: str | None = Field(default=None, max_length=2000)
    business_impact: str | None = Field(default=None, max_length=1000)


class WaiverIn(BaseModel):
    actor: str = Field(min_length=1, max_length=60)
    reason: str = Field(min_length=20, max_length=1000)


def _call(fn):
    with session() as conn:
        try:
            return fn(conn)
        except manager.ServiceError as e:
            raise HTTPException(status_code=e.status, detail=str(e))


@router.get("/catalogue")
def get_catalogue():
    return catalogue.SERVICES


@router.post("/services", status_code=201)
def create_service(body: ServiceIn):
    return _call(lambda c: manager.create(c, body.service_type, body.customer.strip(), body.request.strip(),
                                          body.incident_id, body.title,
                                          body.simulate_failure.model_dump(exclude_none=True) if body.simulate_failure else None,
                                          {"incident_date": body.incident_date, "affected_asset": body.affected_asset,
                                           "context": body.context, "business_impact": body.business_impact}))


@router.get("/services")
def list_services():
    return _call(manager.list_all)


@router.get("/services/{service_id}")
def get_service(service_id: str):
    return _call(lambda c: manager.get(c, service_id))


class IndicatorIn(BaseModel):
    value: str = Field(min_length=1, max_length=2000)
    actor: str = Field(default="customer", min_length=1, max_length=60)


@router.post("/services/{service_id}/indicator", status_code=201)
def submit_indicator(service_id: str, body: IndicatorIn):
    """Submit a URL, domain, IP or address. It is stored as evidence and analysed as text, never visited."""
    def run(c):
        svc = manager.get(c, service_id)
        try:
            return indicators.submit(c, svc["incident_id"], body.value, body.actor.strip())
        except indicators.IndicatorError as e:
            raise HTTPException(status_code=422, detail=str(e))
    return _call(run)


@router.get("/services/{service_id}/agents")
def service_agents(service_id: str):
    return _call(lambda c: agents.build(manager.get(c, service_id)))


@router.post("/services/{service_id}/advance")
def advance_service(service_id: str):
    return _call(lambda c: manager.advance(c, service_id))


@router.post("/services/{service_id}/continue-without-evidence")
def continue_without(service_id: str, body: WaiverIn):
    return _call(lambda c: manager.continue_without(c, service_id, body.actor.strip(), body.reason))


@router.post("/services/{service_id}/complete")
def complete_service(service_id: str):
    """Re-run the completion assessment against current records. Changes the stored outcome, not the plan."""
    def go(conn):
        svc = manager.get(conn, service_id)
        final = any(t["id"] == "T-15" and t["status"] in ("completed", "failed") for t in svc["tasks"])
        out = manager.completion.assess(conn, manager._svc(conn, service_id), svc["tasks"], final=final)
        return out
    return _call(go)


def _report_or_404(conn, service_id: str, version: int | None):
    manager._svc(conn, service_id)
    row = report.fetch(conn, service_id, version)
    if not row:
        raise manager.ServiceError("No report has been generated for this service yet.", 404)
    return row


@router.post("/services/{service_id}/report", status_code=201)
def regenerate_report(service_id: str):
    """Generate a new report version from the current records. The previous version is kept."""
    def go(conn):
        svc = manager.get(conn, service_id)
        if not any(t["id"] == "T-14" and t["status"] == "completed" for t in svc["tasks"]):
            raise manager.ServiceError("The service has not reached completion assessment yet.")
        outcome = manager.completion.assess(conn, manager._svc(conn, service_id), svc["tasks"], final=False)
        res = report.generate(conn, svc, outcome)
        manager.history.record(conn, manager._svc(conn, service_id), "report", f"Report version {res['version']} generated.")
        return res
    return _call(go)


@router.get("/services/{service_id}/reports")
def report_versions(service_id: str):
    def go(conn):
        manager._svc(conn, service_id)
        return report.list_versions(conn, service_id)
    return _call(go)


@router.get("/services/{service_id}/report")
def report_html(service_id: str, version: int | None = None):
    row = _call(lambda c: dict(_report_or_404(c, service_id, version)))
    return Response(row["html"], media_type="text/html")


@router.get("/services/{service_id}/report/pdf")
def report_pdf(service_id: str, version: int | None = None):
    row = _call(lambda c: dict(_report_or_404(c, service_id, version)))
    return Response(row["pdf"], media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{service_id}-report-v{row["version"]}.pdf"'})


@router.get("/services/{service_id}/report/json")
def report_json(service_id: str, version: int | None = None):
    row = _call(lambda c: dict(_report_or_404(c, service_id, version)))
    return Response(row["json"], media_type="application/json",
                    headers={"Content-Disposition": f'attachment; filename="{service_id}-report-v{row["version"]}.json"'})


@router.get("/services/{service_id}/history")
def service_history(service_id: str):
    def go(conn):
        manager._svc(conn, service_id)
        return history.list_versions(conn, service_id)
    return _call(go)


@router.get("/services/{service_id}/history/{version}")
def service_history_version(service_id: str, version: int):
    def go(conn):
        manager._svc(conn, service_id)
        h = history.get(conn, service_id, version)
        if not h:
            raise manager.ServiceError("No such history version.", 404)
        return h
    return _call(go)

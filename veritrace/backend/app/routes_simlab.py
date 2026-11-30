"""Simulation Lab endpoints. Scenario data is synthetic and labelled as a simulation."""
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from .simlab import runner, scenarios

router = APIRouter(prefix="/api/simlab")

LABEL = "Simulation. All evidence is synthetic and no external service is contacted."


class RunIn(BaseModel):
    mode: str = "guided"


@router.get("/scenarios")
def list_scenarios():
    return {"label": LABEL, "scenarios": [
        {"id": s["id"], "name": s["name"], "difficulty": s["difficulty"], "request": s["request"], "shows": s["shows"],
         "expect": s["expect"], "files": sorted(s["build"]().keys())} for s in scenarios.SCENARIOS]}


@router.post("/scenarios/{sid}/run", status_code=201)
def run_scenario(sid: str, body: RunIn):
    if body.mode not in ("guided", "autopilot"):
        raise HTTPException(status_code=422, detail="mode must be guided or autopilot")
    try:
        return {"label": LABEL, **runner.run(sid, body.mode)}
    except KeyError:
        raise HTTPException(status_code=404, detail="No such scenario.")

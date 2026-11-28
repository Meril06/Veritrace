"""Run a Simulation Lab scenario through the real service.

Guided mode stops at the first point that needs a person, so the person does the approving.
Autopilot mode plays the people for a repeatable demo and says so in the records: the waiver reason names the
simulation, and approvals come from 'simlab-approver (simulation)'. Autopilot never skips a gate; it uses the same
endpoints' rules, so a self-approval or a protected target is still refused.
"""
from .. import intake
from ..db import session
from ..qa import gate
from ..reasoning import engine as reasoning
from ..response import engine as response
from ..service import manager
from .scenarios import get

APPROVER = "simlab-approver (simulation)"


def _autopilot(sid: str, iid: str) -> dict:
    steps = []
    for _ in range(8):
        with session() as c:
            s = manager.get(c, sid)
        if s["status"] == "awaiting_evidence":
            with session() as c:
                manager.continue_without(c, sid, "simlab (simulation)", "Simulation: the scenario supplies no further evidence.")
            steps.append("Continued without the missing evidence (written reason recorded).")
        elif s["status"] == "awaiting_approval":
            with session() as c:
                pend = [a for a in response.list_actions(c, iid) if a["status"] == "pending_approval"]
                for a in pend:
                    try:
                        response.approve(c, iid, a["id"], APPROVER, "Simulation approval.")
                    except Exception as e:  # noqa: BLE001 - a refused approval is recorded by the engine
                        steps.append(f"Approval of {a['id']} refused: {e}")
            steps.append(f"Approved {len(pend)} proposed action(s) as '{APPROVER}'.")
        elif s["status"] == "blocked" and (s.get("pause") or {}).get("type") == "escalation":
            with session() as c:
                latest = (gate.latest(c, iid) or {}).get("latest") or {}
                for it in latest.get("issues") or []:
                    if it["level"] != "blocking":
                        continue
                    try:
                        if it["fix"] == "acknowledge":
                            gate.acknowledge(c, iid, it["target"], it["kind"], "Simulation: disclosed as unresolved.", "simlab (simulation)")
                        elif it["fix"] == "revise_claim":
                            reasoning.revise_claim(c, iid, it["ref"], None, "simlab (simulation)")
                    except Exception as e:  # noqa: BLE001
                        steps.append(f"Could not clear {it['id']}: {e}")
            steps.append("Resolved reviewer blocks that may be disclosed or revised.")
        else:
            break
        with session() as c:
            manager.advance(c, sid)
    return {"autopilot_steps": steps}


def run(scenario_id: str, mode: str) -> dict:
    sc = get(scenario_id)
    if not sc:
        raise KeyError(scenario_id)
    with session() as c:
        svc = manager.create(c, "phishing", "Simulation Lab", sc["request"], None, f"Simulation: {sc['name']}", sc["fault"], None)
    sid, iid = svc["id"], svc["incident_id"]
    with session() as c:
        for name, data in sc["build"]().items():
            intake.process_upload(c, iid, name, data, "simlab (simulation)")
    with session() as c:
        manager.advance(c, sid)
    extra = _autopilot(sid, iid) if mode == "autopilot" else {"autopilot_steps": []}
    with session() as c:
        final = manager.get(c, sid)
    return {"service_id": sid, "incident_id": iid, "scenario": sc["id"], "mode": mode, "status": final["status"],
            **extra}

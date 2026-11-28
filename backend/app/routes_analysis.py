"""Analysis endpoints: run the pipeline and read observations, findings, correlations."""
import json
from typing import Optional

from fastapi import APIRouter

from .analysis import file_analyzer
from .analysis.pipeline import SEVERITY_RANK, run_analysis
from .db import session
from .routes_incidents import get_incident_or_404

router = APIRouter(prefix="/api")


@router.post("/incidents/{incident_id}/analyze")
def analyze(incident_id: str):
    with session() as conn:
        get_incident_or_404(conn, incident_id)
        return run_analysis(conn, incident_id)


@router.get("/incidents/{incident_id}/observations")
def observations(incident_id: str, kind: Optional[str] = None):
    with session() as conn:
        get_incident_or_404(conn, incident_id)
        sql = "SELECT id, evidence_id, kind, value, ts, detail FROM observations WHERE incident_id = ?"
        args: list = [incident_id]
        if kind:
            sql += " AND kind = ?"
            args.append(kind)
        rows = conn.execute(sql + " ORDER BY id", args).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["detail"] = json.loads(d["detail"])
            out.append(d)
        return out


@router.get("/incidents/{incident_id}/findings")
def findings(incident_id: str):
    with session() as conn:
        get_incident_or_404(conn, incident_id)
        rows = conn.execute(
            "SELECT id, rule_id, title, description, severity, classification, evidence_ids, "
            "observation_ids FROM findings WHERE incident_id = ?", (incident_id,)
        ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["evidence_ids"] = json.loads(d["evidence_ids"])
            d["observation_ids"] = json.loads(d["observation_ids"])
            out.append(d)
        out.sort(key=lambda f: (-SEVERITY_RANK[f["severity"]], f["id"]))
        return out


@router.get("/incidents/{incident_id}/correlations")
def correlations(incident_id: str):
    with session() as conn:
        get_incident_or_404(conn, incident_id)
        rows = conn.execute(
            "SELECT id, link_type, classification, rule_id, link_key, obs_a, obs_b, evidence_a, evidence_b, "
            "explanation FROM correlations WHERE incident_id = ? ORDER BY id", (incident_id,)
        ).fetchall()
        return [dict(r) for r in rows]


@router.get("/ioc-list")
def ioc_list():
    with session() as conn:
        rows = conn.execute("SELECT indicator, type, label, source FROM ioc_list ORDER BY type, indicator")
        return {"note": "Synthetic local list. Not a live threat feed.", "items": [dict(r) for r in rows],
                "yara": file_analyzer.yara_status()}


@router.get("/incidents/{incident_id}/analysis-runs")
def analysis_runs(incident_id: str):
    """Execution records, one per analyzer per evidence item, in the standard output shape."""
    import json as _json
    with session() as conn:
        get_incident_or_404(conn, incident_id)
        out = []
        for r in conn.execute("SELECT * FROM analysis_runs WHERE incident_id = ? ORDER BY id", (incident_id,)):
            d = dict(r)
            d["analysis_id"] = d.pop("id")
            d.pop("incident_id")
            for k in ("indicators", "findings", "warnings", "errors"):
                d[k] = _json.loads(d[k])
            out.append(d)
        return out

"""Evaluation endpoints and demo-sample helpers. The benchmark runs in a child process with its own
temporary data directory, so it never touches real incidents."""
import json
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, HTTPException
from fastapi.responses import PlainTextResponse

from .db import session
from .evaluation.cases import CASES, METRICS, SAMPLES

router = APIRouter(prefix="/api")
BACKEND = Path(__file__).resolve().parent.parent


@router.post("/evaluation/run", status_code=201)
def run_benchmark():
    try:
        p = subprocess.run([sys.executable, "-m", "app.evaluation.run_cases"], cwd=BACKEND, capture_output=True,
                           text=True, timeout=240)
    except subprocess.TimeoutExpired:
        raise HTTPException(status_code=504, detail="The benchmark did not finish within 240 seconds.")
    if p.returncode != 0:
        raise HTTPException(status_code=500, detail="The benchmark failed to run: " + p.stderr.strip()[-400:])
    result = json.loads(p.stdout)
    rid = "BM-" + uuid.uuid4().hex[:8].upper()
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with session() as conn:
        conn.execute("INSERT INTO benchmark_runs (id, ts, status, sample_size, seconds, result) VALUES (?,?,?,?,?,?)",
                     (rid, ts, "completed", result["sample_size"], result["seconds"], json.dumps(result)))
    return {"id": rid, "ts": ts, **result}


@router.get("/evaluation/runs")
def list_runs():
    with session() as conn:
        rows = conn.execute("SELECT id, ts, status, sample_size, seconds FROM benchmark_runs ORDER BY ts DESC, rowid DESC").fetchall()
    return [dict(r) for r in rows]


@router.get("/evaluation/runs/{rid}")
def get_run(rid: str):
    with session() as conn:
        r = conn.execute("SELECT * FROM benchmark_runs WHERE id = ?", (rid,)).fetchone()
    if not r:
        raise HTTPException(status_code=404, detail="No such benchmark run.")
    return {"id": r["id"], "ts": r["ts"], **json.loads(r["result"])}


@router.get("/evaluation/latest")
def latest():
    with session() as conn:
        r = conn.execute("SELECT * FROM benchmark_runs ORDER BY ts DESC, rowid DESC LIMIT 1").fetchone()
    if not r:
        return None
    return {"id": r["id"], "ts": r["ts"], **json.loads(r["result"])}


@router.get("/evaluation/metrics")
def metric_definitions():
    return [{"id": k, "name": n, "definition": d} for k, n, d in METRICS]


# Sample cases for the sign-in service. They are demo inputs only and are not part of the benchmark above.
SIGNIN_DEMOS = [
    {"id": "S1", "name": "Sign-in: suspected takeover", "dir": "account-takeover",
     "request": "A user reported an unexpected MFA prompt. Please check their sign-ins on 22 Nov."},
    {"id": "S2", "name": "Sign-in: travel with a VPN", "dir": "legit-travel",
     "request": "Our monitoring flagged a sign-in from Singapore. Is this a problem?"},
    {"id": "S3", "name": "Sign-in: password spray", "dir": "password-spray",
     "request": "We saw many failed sign-ins overnight. Did any succeed?"},
]


def _all_cases():
    return [{**c, "service_type": "phishing"} for c in CASES] + [{**c, "service_type": "signin"} for c in SIGNIN_DEMOS]


@router.get("/demo/cases")
def demo_cases():
    return [{"id": c["id"], "name": c["name"], "request": c["request"], "fault": c.get("fault"),
             "service_type": c["service_type"],
             "files": sorted(p.name for p in (SAMPLES / c["dir"]).iterdir())} for c in _all_cases()]


@router.get("/demo/cases/{cid}/files/{name}", response_class=PlainTextResponse)
def demo_file(cid: str, name: str):
    case = next((c for c in _all_cases() if c["id"] == cid), None)
    if not case:
        raise HTTPException(status_code=404, detail="No such sample case.")
    path = SAMPLES / case["dir"] / name
    if path.name != name or not path.is_file():
        raise HTTPException(status_code=404, detail="No such sample file.")
    return path.read_text(errors="replace")

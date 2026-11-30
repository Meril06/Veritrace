"""Versioned service history.

A snapshot is stored at each milestone (request, plan, every pause and status change, replan, waiver,
report). Each holds the request, contract, tasks, evidence, findings, hypotheses, QA, actions, approvals,
execution, verification and report version as they were then. Nothing is edited after it is written.
"""
import json

from ..db import now_iso
from ..qa import gate
from ..reasoning import engine as reasoning
from ..reasoning.context import load_ctx
from ..response import engine as response

AREAS = ["request", "contract", "tasks", "evidence", "findings", "hypotheses", "qa", "actions", "approvals",
         "execution", "verification", "report"]


def _snapshot(conn, svc: dict) -> dict:
    iid = svc["incident_id"]
    ctx = load_ctx(conn, iid)
    run = reasoning.latest(conn, iid)
    qa = gate.latest(conn, iid).get("latest")
    acts = response.list_actions(conn, iid)
    rep = conn.execute("SELECT version, digest FROM service_reports WHERE service_id = ? ORDER BY version DESC LIMIT 1",
                       (svc["id"],)).fetchone()
    integ = {r["id"]: r["integrity_status"] for r in conn.execute(
        "SELECT id, integrity_status FROM evidence WHERE incident_id = ?", (iid,))}
    tasks = conn.execute("SELECT id, status, attempt FROM service_tasks WHERE service_id = ? ORDER BY id", (svc["id"],)).fetchall()
    return {
        "request": {"customer": svc["customer"], "text": svc["request"]},
        "contract": {"completion_status": svc["contract"]["completion_status"], "limitations": [l["text"] for l in svc["limitations"]],
                     "waiver": svc["waiver"]["reason"] if svc["waiver"] else None},
        "tasks": {t["id"]: f"{t['status']} (attempt {t['attempt']})" for t in tasks},
        "evidence": {e["id"]: f"{e['sha256'][:12]} {integ.get(e['id'], 'pending')}" for e in ctx.evidence},
        "findings": {f["id"]: f["title"] for f in ctx.findings},
        "hypotheses": {h["id"]: h["status"] for h in run["payload"]["hypotheses"]} if run else {},
        "qa": {"verdict": qa["verdict"], "review": qa["run"]} if qa else {},
        "actions": {a["id"]: f"{a['template_name']} {a['target']}: {a['status']}" for a in acts},
        "approvals": {a["id"]: f"{a['approval']['approver']} {'rejected' if a['approval'].get('rejected') else 'approved'}"
                      for a in acts if a["approval"]},
        "execution": {a["id"]: a["execution"]["at"] for a in acts if a["execution"]},
        "verification": {a["id"]: a["verification"]["outcome"] for a in acts if a["verification"]},
        "report": {"version": rep["version"], "digest": rep["digest"][:16]} if rep else {},
        "status": svc["status"],
    }


def record(conn, svc: dict, kind: str, label: str) -> None:
    n = conn.execute("SELECT COALESCE(MAX(version), 0) + 1 AS n FROM service_history WHERE service_id = ?",
                     (svc["id"],)).fetchone()["n"]
    conn.execute("INSERT INTO service_history (service_id, version, ts, kind, label, snapshot) VALUES (?, ?, ?, ?, ?, ?)",
                 (svc["id"], n, now_iso(), kind, label, json.dumps(_snapshot(conn, svc))))


def _changes(prev: dict | None, cur: dict) -> list[str]:
    if prev is None:
        return ["Initial record"]
    out = []
    for area in AREAS:
        a, b = prev.get(area), cur.get(area)
        if a == b:
            continue
        if isinstance(a, dict) and isinstance(b, dict):
            keys = sorted(set(a) | set(b))
            diff = [k for k in keys if a.get(k) != b.get(k)]
            out.append(f"{area}: " + ", ".join(diff[:6]) + (f" and {len(diff) - 6} more" if len(diff) > 6 else ""))
        else:
            out.append(area)
    return out


def list_versions(conn, sid: str) -> list[dict]:
    rows = conn.execute("SELECT version, ts, kind, label, snapshot FROM service_history WHERE service_id = ? ORDER BY version",
                        (sid,)).fetchall()
    out, prev = [], None
    for r in rows:
        snap = json.loads(r["snapshot"])
        out.append({"version": r["version"], "ts": r["ts"], "kind": r["kind"], "label": r["label"],
                    "status": snap["status"], "changes": _changes(prev, snap)})
        prev = snap
    return out


def get(conn, sid: str, version: int) -> dict | None:
    r = conn.execute("SELECT version, ts, kind, label, snapshot FROM service_history WHERE service_id = ? AND version = ?",
                     (sid, version)).fetchone()
    return {**{k: r[k] for k in ("version", "ts", "kind", "label")}, "snapshot": json.loads(r["snapshot"])} if r else None

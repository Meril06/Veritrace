"""Run the reasoning stage for one incident and keep every run as a numbered version.

A run reads only stored analysis rows. Its output is a deterministic function of those rows,
so the same evidence always gives the same result. Runs are kept (not overwritten) so a later
stage can replay what was known when.
"""
import hashlib
import json
import sqlite3

from .. import audit
from ..db import now_iso
from . import assessment
from . import claims as claim_check
from . import contradictions as contra
from . import debt as debt_mod
from . import graph as graph_mod
from . import hypotheses as hyp
from . import reviewer, story
from .context import Ctx, load_ctx


class NotReady(Exception):
    """Raised when there is no analysis to reason over."""


def input_digest(ctx: Ctx) -> str:
    basis = {
        "evidence": sorted((e["id"], e["sha256"], e["analysis_status"]) for e in ctx.evidence),
        "findings": sorted((f["id"], f["rule_id"], f["severity"], tuple(f["evidence_ids"])) for f in ctx.findings),
        "correlations": sorted((c["id"], c["link_type"], c["link_key"]) for c in ctx.corr),
        "incident": (ctx.incident["severity"], ctx.incident["category"]),
    }
    return hashlib.sha256(json.dumps(basis, sort_keys=True).encode()).hexdigest()


def _claims(conn: sqlite3.Connection, incident_id: str, ctx: Ctx) -> list[dict]:
    """Re-check every stored analyst claim against the current evidence."""
    out = []
    for r in conn.execute("SELECT id, text, source, revision_status, original_text FROM claims "
                          "WHERE incident_id = ? ORDER BY id", (incident_id,)):
        result = claim_check.check_claim(r["text"], ctx)
        kind = claim_check.classify(r["text"], result)
        fb = claim_check.feedback(result)
        conn.execute("UPDATE claims SET verdict = ?, result = ?, claim_type = ?, reviewer_feedback = ? "
                     "WHERE incident_id = ? AND id = ?",
                     (result["verdict"], json.dumps(result), kind, fb, incident_id, r["id"]))
        out.append({"id": r["id"], "text": r["text"], "source": r["source"], "verdict": result["verdict"],
                    "validation_status": result["verdict"], "claim_type": kind, "reviewer_feedback": fb,
                    "revision_status": r["revision_status"], "original_text": r["original_text"],
                    "evidence_ids": result["evidence_ids"], "result": result})
    return out


def build_payload(conn: sqlite3.Connection, incident_id: str) -> tuple[dict, Ctx]:
    ctx = load_ctx(conn, incident_id)
    if not ctx.obs:
        raise NotReady("Run analysis first: there are no observations to reason over.")
    contradictions = contra.detect(ctx)
    gaps = debt_mod.assess(ctx)
    hypotheses = hyp.build(ctx, contradictions, gaps)
    debt_mod.escalate(gaps, hypotheses)
    narrative = story.build(ctx, contradictions, gaps)
    claim_rows = _claims(conn, incident_id, ctx)
    review = reviewer.review(ctx, hypotheses, contradictions, gaps, narrative, claim_rows)
    graph = graph_mod.build(ctx, hypotheses, contradictions, gaps)
    payload = {
        "assessment": assessment.build(ctx, hypotheses, gaps, contradictions),
        "scoring": hyp.SCORING, "hypotheses": hypotheses, "evidence_debt": gaps,
        "contradictions": contradictions, "story": narrative, "review": review, "graph": graph,
        "claims": claim_rows,
    }
    return payload, ctx


def run_reasoning(conn: sqlite3.Connection, incident_id: str, actor: str = "analyst") -> dict:
    payload, ctx = build_payload(conn, incident_id)
    row = conn.execute("SELECT COALESCE(MAX(version), 0) AS v FROM reasoning_runs WHERE incident_id = ?",
                       (incident_id,)).fetchone()
    version = row["v"] + 1
    digest = input_digest(ctx)
    conn.execute(
        "INSERT INTO reasoning_runs (incident_id, version, created_at, input_digest, payload) VALUES (?, ?, ?, ?, ?)",
        (incident_id, version, now_iso(), digest, json.dumps(payload)))
    summary = {
        "version": version,
        "hypotheses": {h["id"]: h["status"] for h in payload["hypotheses"]},
        "contradictions": len(payload["contradictions"]),
        "evidence_debt": len(payload["evidence_debt"]),
        "challenges_blocking": payload["review"]["blocking"],
        "challenges_advisory": payload["review"]["advisory"],
        "input_digest": digest[:16],
    }
    audit.record(conn, incident_id, actor, "reasoning_completed", summary)
    return summary


def latest(conn: sqlite3.Connection, incident_id: str) -> dict | None:
    row = conn.execute("SELECT version, created_at, input_digest, payload FROM reasoning_runs "
                       "WHERE incident_id = ? ORDER BY version DESC LIMIT 1", (incident_id,)).fetchone()
    if not row:
        return None
    ctx = load_ctx(conn, incident_id)
    return {"version": row["version"], "created_at": row["created_at"],
            "stale": input_digest(ctx) != row["input_digest"], "input_digest": row["input_digest"],
            "payload": json.loads(row["payload"])}


def versions(conn: sqlite3.Connection, incident_id: str) -> list[dict]:
    out = []
    for r in conn.execute("SELECT version, created_at, input_digest, payload FROM reasoning_runs "
                          "WHERE incident_id = ? ORDER BY version", (incident_id,)):
        p = json.loads(r["payload"])
        out.append({"version": r["version"], "created_at": r["created_at"], "input_digest": r["input_digest"][:16],
                    "hypotheses": {h["id"]: h["status"] for h in p["hypotheses"]},
                    "blocking": p["review"]["blocking"]})
    return out


def add_claim(conn: sqlite3.Connection, incident_id: str, text: str, actor: str = "analyst") -> dict:
    ctx = load_ctx(conn, incident_id)
    if not ctx.obs:
        raise NotReady("Run analysis first: Claim Check needs recorded observations.")
    result = claim_check.check_claim(text, ctx)
    n = conn.execute("SELECT COUNT(*) AS n FROM claims WHERE incident_id = ?", (incident_id,)).fetchone()["n"]
    cid = f"CL-{n + 1:03d}"
    kind = claim_check.classify(text, result)
    fb = claim_check.feedback(result)
    conn.execute("INSERT INTO claims (id, incident_id, text, source, verdict, result, created_at, claim_type, "
                 "reviewer_feedback) VALUES (?, ?, ?, 'analyst', ?, ?, ?, ?, ?)",
                 (cid, incident_id, text, result["verdict"], json.dumps(result), now_iso(), kind, fb))
    audit.record(conn, incident_id, actor, "claim_checked",
                 {"claim_id": cid, "verdict": result["verdict"], "claim_type": kind})
    return {"id": cid, "text": text, "source": "analyst", "verdict": result["verdict"],
            "validation_status": result["verdict"], "claim_type": kind, "reviewer_feedback": fb,
            "revision_status": "original", "original_text": None, "evidence_ids": result["evidence_ids"],
            "result": result}


def revise_claim(conn: sqlite3.Connection, incident_id: str, claim_id: str, text: str | None,
                 actor: str = "analyst") -> dict:
    """Replace a claim's wording (the checker's suggested correction unless text is given), keep the
    original, check the new wording, and run reasoning again so the reviewer sees the revision."""
    row = conn.execute("SELECT * FROM claims WHERE incident_id = ? AND id = ?", (incident_id, claim_id)).fetchone()
    if not row:
        raise NotReady(f"No claim {claim_id} in this incident.")
    old = json.loads(row["result"])
    new_text = (text or "").strip() or old.get("suggested_correction", "").strip()
    if not new_text:
        raise ValueError("The checker has no safe wording for this claim. Provide the revised text yourself.")
    ctx = load_ctx(conn, incident_id)
    result = claim_check.check_claim(new_text, ctx)
    ok = result["verdict"] in ("Supported", "Partly supported")
    conn.execute("UPDATE claims SET text = ?, original_text = COALESCE(original_text, ?), revision_status = ? "
                 "WHERE incident_id = ? AND id = ?",
                 (new_text, row["text"], "revised" if ok else "revision_insufficient", incident_id, claim_id))
    audit.record(conn, incident_id, actor, "claim_revised",
                 {"claim_id": claim_id, "before": row["text"], "after": new_text,
                  "verdict_before": row["verdict"], "verdict_after": result["verdict"]})
    summary = run_reasoning(conn, incident_id, actor)
    return {"claim": next(c for c in list_claims(conn, incident_id) if c["id"] == claim_id),
            "reasoning_version": summary["version"]}


def list_claims(conn: sqlite3.Connection, incident_id: str) -> list[dict]:
    return [{"id": r["id"], "text": r["text"], "source": r["source"], "verdict": r["verdict"],
             "validation_status": r["verdict"], "claim_type": r["claim_type"],
             "reviewer_feedback": r["reviewer_feedback"], "revision_status": r["revision_status"],
             "original_text": r["original_text"], "evidence_ids": json.loads(r["result"])["evidence_ids"],
             "result": json.loads(r["result"]), "created_at": r["created_at"]}
            for r in conn.execute("SELECT * FROM claims WHERE incident_id = ? ORDER BY id", (incident_id,))]

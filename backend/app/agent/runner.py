"""Run the case agent, store the run and its trace, and read them back.

Mode is chosen like this: if a model is available (VERITRACE_AI=on and ANTHROPIC_API_KEY) the model drives the tools;
otherwise the rule planner does. If the model fails (network, bad output, turn limit) the run falls back to the rule
planner and says so. Either way the same tools and the same verifier apply, and the run ends with a hash of its trace
that is written to the incident's audit chain.
"""
import hashlib
import json

from .. import audit
from ..db import now_iso
from . import drivers, providers
from .toolbox import Toolbox

LLM_ACTOR = "ai_agent"
RULE_ACTOR = "service_manager"          # unchanged from before the agent existed, so the older flow keeps its actor name
AGENT_ACTORS = {LLM_ACTOR, RULE_ACTOR}
CATEGORY_SERVICE = {"account": "signin", "malware": "file_triage"}


model_name = providers.model_name


def status() -> dict:
    on, replay = providers.available(), providers.cassette_count()
    return {"llm_available": on, "mode": "llm" if on else "rules", "model": model_name() if on else None,
            "provider": providers.provider_name() if on else None, "replay_recordings": replay,
            "requests_today": providers.requests_today(), "daily_budget": providers.daily_budget() or None,
            "note": ("A language model chooses the tool calls; the deterministic verifier checks every claim and action."
                     if on else "No model is configured. The rule planner drives the same tools and the same verifier. "
                                "Set VERITRACE_AI=on and a provider key (see RUNBOOK) to let a model drive; free tiers work.")
            + (f" {replay} recorded model run(s) can be replayed without a network." if replay else "")}


def service_type_for(conn, incident_id: str) -> str:
    cat = conn.execute("SELECT category FROM incidents WHERE id = ?", (incident_id,)).fetchone()["category"]
    return CATEGORY_SERVICE.get(cat, "phishing")


def _stats(conn, run_id: str) -> dict:
    rows = [dict(r) for r in conn.execute("SELECT kind, tool, verdict, output FROM agent_steps WHERE run_id = ? ORDER BY seq", (run_id,))]
    tools = [r for r in rows if r["kind"] == "tool"]
    return {"steps": len(rows), "tool_calls": len(tools),
            "accepted": sum(1 for r in tools if r["verdict"] == "accepted"),
            "rejected": sum(1 for r in rows if r["verdict"] == "rejected" and r["kind"] != "finish"),
            "proposals_accepted": sum(1 for r in tools if r["tool"] == "propose_action" and r["verdict"] == "accepted"),
            "proposals_rejected": sum(1 for r in tools if r["tool"] == "propose_action" and r["verdict"] == "rejected")}


def run(conn, incident_id: str, *, service_type: str | None = None, service_id: str | None = None,
        llm=None, use_llm: bool | None = None) -> dict:
    """Run the agent on one case. `llm` is a callable like providers.make_call() (tests pass a scripted one).

    Order of preference: an explicit `llm`; a recorded run for this exact evidence (VERITRACE_AGENT_REPLAY); the
    configured live model; the rule planner. use_llm=False forces the rule planner."""
    service_type = service_type or service_type_for(conn, incident_id)
    fp = providers.fingerprint(conn, incident_id, service_type)
    call, mode, model, recorder = None, "rules", None, None
    if use_llm is not False:
        cas = None if llm is not None else providers.load_cassette(fp)
        if llm is not None:
            call, mode, model = llm, "llm", model_name()
        elif cas:
            call, mode, model = providers.Replay(cas), "llm (replay)", f"{cas.get('model', 'unknown')} (recorded {cas.get('recorded_at', '')[:10]})"
        elif providers.available():
            try:
                recorder = providers.Recorder(providers.make_call())
                call, mode, model = recorder, "llm", model_name()
            except providers.LLMError:
                call = None
    use_llm = call is not None
    n = conn.execute("SELECT COUNT(*) AS n FROM agent_runs").fetchone()["n"]
    rid = f"AG-{n + 1:03d}"
    conn.execute("INSERT INTO agent_runs (id, incident_id, service_id, mode, model, status, started_at) VALUES (?, ?, ?, ?, ?, 'running', ?)",
                 (rid, incident_id, service_id, mode, model, now_iso()))
    audit.record(conn, incident_id, LLM_ACTOR if use_llm else RULE_ACTOR, "agent_run_started",
                 {"run_id": rid, "mode": mode, "model": model, "service_type": service_type})
    note, final_status, usage = "", "completed", {}
    tb = Toolbox(conn, incident_id, rid, LLM_ACTOR if use_llm else RULE_ACTOR, service_type, append_cites=use_llm)
    if use_llm:
        try:
            usage = drivers.drive_llm(tb, call)
            if recorder is not None and tb.finished:
                recorder.save(fp, {"model": model, "provider": providers.provider_name(), "service_type": service_type})
        except Exception as e:  # noqa: BLE001 - every failure is recorded and the rule planner takes over
            note = f"The model run failed ({type(e).__name__}: {str(e)[:160]}). The rule planner finished the case."
            final_status, mode = "degraded", "rules (fallback)"
            tb.step("fallback", None, {}, {"reason": note}, "info", note)
            tb = Toolbox(conn, incident_id, rid, RULE_ACTOR, service_type)
            tb.seq = conn.execute("SELECT COALESCE(MAX(seq), 0) AS m FROM agent_steps WHERE run_id = ?", (rid,)).fetchone()["m"]
            drivers.drive_rules(tb)
    else:
        drivers.drive_rules(tb)
    result = tb.result or {"headline": "", "claims": []}
    stats = {**_stats(conn, rid), "claims_verified": sum(1 for c in result["claims"] if c["verdict"] == "verified"),
             "claims_rejected": sum(1 for c in result["claims"] if c["verdict"] == "rejected"), **usage}
    trace = [dict(r) for r in conn.execute("SELECT seq, kind, tool, input, output, verdict, reason FROM agent_steps WHERE run_id = ? ORDER BY seq", (rid,))]
    digest = hashlib.sha256(json.dumps(trace, sort_keys=True).encode()).hexdigest()
    stats["trace_sha256"] = digest
    conn.execute("UPDATE agent_runs SET status = ?, mode = ?, finished_at = ?, note = ?, result = ?, stats = ? WHERE id = ?",
                 (final_status, mode, now_iso(), note, json.dumps(result), json.dumps(stats), rid))
    audit.record(conn, incident_id, LLM_ACTOR if use_llm else RULE_ACTOR, "agent_run_finished",
                 {"run_id": rid, "mode": mode, "status": final_status, "trace_sha256": digest,
                  "claims_verified": stats["claims_verified"], "claims_rejected": stats["claims_rejected"],
                  "proposals_accepted": stats["proposals_accepted"], "proposals_rejected": stats["proposals_rejected"]})
    return get_run(conn, rid)


def _run_row(r) -> dict:
    d = dict(r)
    d["result"] = json.loads(d["result"] or "{}")
    d["stats"] = json.loads(d["stats"] or "{}")
    return d


def get_run(conn, run_id: str) -> dict | None:
    r = conn.execute("SELECT * FROM agent_runs WHERE id = ?", (run_id,)).fetchone()
    if not r:
        return None
    d = _run_row(r)
    d["steps"] = [{**dict(s), "input": json.loads(s["input"]), "output": json.loads(s["output"])}
                  for s in conn.execute("SELECT seq, ts, kind, tool, input, output, verdict, reason FROM agent_steps WHERE run_id = ? ORDER BY seq", (run_id,))]
    return d


def list_runs(conn, incident_id: str) -> list[dict]:
    return [_run_row(r) for r in conn.execute("SELECT * FROM agent_runs WHERE incident_id = ? ORDER BY rowid DESC", (incident_id,))]


def latest_for_service(conn, service_id: str, incident_id: str) -> dict | None:
    r = conn.execute("SELECT id FROM agent_runs WHERE service_id = ? OR (service_id IS NULL AND incident_id = ?) "
                     "ORDER BY rowid DESC LIMIT 1", (service_id, incident_id)).fetchone()
    return get_run(conn, r["id"]) if r else None

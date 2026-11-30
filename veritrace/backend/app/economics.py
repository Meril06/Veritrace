"""Unit economics of the firm. Measured numbers come from stored records; everything else is a labelled assumption.

Measured: model calls and tokens per run (agent_runs.stats), human touches per case (metrics), time to report (SLA clock).
Assumed (editable via env, shown next to every figure): the paid-API price per million tokens, how long a person takes to
do a case by hand, a person's hourly cost, and the minutes one human decision takes. On a free provider tier the real
cash cost of the model is $0, so both figures are given and never mixed.
"""
import json
import os
import statistics

from . import firmdesk, metrics


def _f(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except ValueError:
        return default


def assumptions() -> dict:
    return {
        "paid_input_usd_per_mtok": _f("VERITRACE_ASSUME_IN_PRICE", 3.0),
        "paid_output_usd_per_mtok": _f("VERITRACE_ASSUME_OUT_PRICE", 15.0),
        "manual_minutes_per_case": _f("VERITRACE_ASSUME_MANUAL_MIN", 90.0),
        "analyst_usd_per_hour": _f("VERITRACE_ASSUME_HOURLY", 60.0),
        "minutes_per_human_decision": _f("VERITRACE_ASSUME_DECISION_MIN", 5.0),
        "workday_hours": 8.0,
        "note": "Prices and manual times are assumptions for illustration, not measurements. Change them with VERITRACE_ASSUME_* "
                "environment variables. Token counts, touches and elapsed times are measured from this workspace's records.",
    }


def compute(conn) -> dict:
    a = assumptions()
    m = metrics.firm_metrics(conn)
    runs = [json.loads(r["stats"] or "{}") for r in conn.execute("SELECT stats FROM agent_runs")]
    model_runs = [s for s in runs if s.get("model_calls")]
    tin = sum(s.get("input_tokens", 0) for s in model_runs)
    tout = sum(s.get("output_tokens", 0) for s in model_runs)
    n_cases = m["cases"]
    paid = tin / 1e6 * a["paid_input_usd_per_mtok"] + tout / 1e6 * a["paid_output_usd_per_mtok"]
    per_case_paid = paid / len(model_runs) if model_runs else None
    sla = firmdesk.sla_summary(conn)
    touches_pc = m["human_touches_per_case"]
    human_min = (touches_pc or 0) * a["minutes_per_human_decision"]
    manual_cost = a["manual_minutes_per_case"] / 60 * a["analyst_usd_per_hour"]
    firm_cost = human_min / 60 * a["analyst_usd_per_hour"] + (per_case_paid or 0)
    per_day = (a["workday_hours"] * 60 / human_min) if human_min else None
    manual_per_day = a["workday_hours"] * 60 / a["manual_minutes_per_case"]
    return {
        "assumptions": a,
        "measured": {
            "cases": n_cases, "agent_runs": len(runs), "runs_with_model": len(model_runs),
            "model_calls": sum(s.get("model_calls", 0) for s in model_runs), "input_tokens": tin, "output_tokens": tout,
            "avg_tokens_per_model_run": round((tin + tout) / len(model_runs)) if model_runs else None,
            "human_touches_per_case": touches_pc, "manual_touches_per_case": m["manual_touches_per_case"],
            "median_time_to_report_s": sla["median_report_s"],
        },
        "cost_per_case": {
            "model_cash_cost_free_tier_usd": 0.0,
            "model_cost_at_paid_prices_usd": round(per_case_paid, 4) if per_case_paid is not None else None,
            "human_time_minutes": round(human_min, 1),
            "human_time_usd": round(human_min / 60 * a["analyst_usd_per_hour"], 2),
            "total_usd_paid_prices": round(firm_cost, 2),
            "manual_firm_usd": round(manual_cost, 2),
            "saving_pct": round(100 * (1 - firm_cost / manual_cost), 1) if manual_cost else None,
        },
        "throughput": {"cases_per_person_per_day": round(per_day, 1) if per_day else None,
                       "manual_cases_per_person_per_day": round(manual_per_day, 1),
                       "multiple": round(per_day / manual_per_day, 1) if per_day else None},
        "speed": {"median_time_to_report_s": sla["median_report_s"], "manual_baseline_s": a["manual_minutes_per_case"] * 60},
    }

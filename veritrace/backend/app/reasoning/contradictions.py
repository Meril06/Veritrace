"""Contradiction detector.

Evidence disagreement is a finding in its own right. Nothing here resolves a contradiction;
each record says what was claimed, what conflicts, and what state it is left in.

kind 'conflict'     two records disagree with each other.
kind 'unconfirmed'  a suspicious item is present but the record that would confirm the next step is not.
"""
from .context import ALLOWED, BLOCKED, Ctx


def _record(rule_id, kind, claim, conflict, resolution, evidence_ids, obs_ids):
    return {"rule_id": rule_id, "kind": kind, "claim": claim, "conflict": conflict, "resolution": resolution,
            "evidence_ids": sorted(set(evidence_ids)), "observation_ids": list(obs_ids)}


def detect(ctx: Ctx) -> list[dict]:
    out: list[dict] = []
    obs_by_id = ctx.obs_by_id()

    # CON-001: a related event is dated before the email that supposedly caused it.
    email_ts = ctx.email_ts
    if email_ts:
        linked = ctx.linked_evidence(ctx.email_evidence)
        flagged: set[str] = set()
        for f in ctx.findings:
            if f["rule_id"] in ("R-NET-001", "R-END-001"):
                flagged.update(f["observation_ids"])
        domains = ctx.email_domains()
        earliest: dict[str, dict] = {}
        for o in ctx.obs:
            if o["evidence_id"] in linked and o["ts"] and o["ts"] < email_ts:
                relevant = o["id"] in flagged or (o["kind"] == "dns_query" and o["value"] in domains)
                if relevant and (o["evidence_id"] not in earliest or o["ts"] < earliest[o["evidence_id"]]["ts"]):
                    earliest[o["evidence_id"]] = o
        for ev_id, o in sorted(earliest.items()):
            out.append(_record(
                "CON-001", "conflict", f"Activity in {ev_id} was caused by the email",
                f"{o['kind'].replace('_', ' ')} '{o['value']}' is dated {o['ts']}, before the email was "
                f"received at {email_ts}.",
                "Unresolved: the recorded order does not fit a causal link. Check clock sources.",
                set(ctx.email_evidence) | {ev_id}, [o["id"]] + [e["id"] for e in ctx.email_obs]))

    # CON-002: the same connection is recorded both as allowed and as blocked.
    groups: dict[tuple, list[dict]] = {}
    for o in ctx.kind("network_connection"):
        d = o["detail"]
        groups.setdefault((d.get("device"), d.get("dst_ip"), d.get("dst_port")), []).append(o)
    for (dev, dst, port), rows in sorted(groups.items(), key=lambda kv: str(kv[0])):
        outcomes = {r["detail"].get("outcome") for r in rows}
        if outcomes & ALLOWED and outcomes & BLOCKED:
            out.append(_record(
                "CON-002", "conflict", f"Connection to {dst}:{port} had one outcome",
                f"Records show both allowed and blocked outcomes for {dst}:{port} from {dev or 'unknown device'}.",
                "Unresolved: the source logs disagree.",
                {r["evidence_id"] for r in rows}, [r["id"] for r in rows]))

    # CON-003: the uploaded headers claim both a pass and a fail.
    for ev_id in sorted(ctx.email_evidence):
        claims = [o for o in ctx.kind("auth_claim", evidence_ids={ev_id})]
        results = {o["detail"].get("mechanism"): o["detail"].get("result") for o in claims}
        passed = [k for k, v in results.items() if v == "pass"]
        failed = [k for k, v in results.items() if v in ("fail", "softfail")]
        if passed and failed:
            out.append(_record(
                "CON-003", "conflict", "The sender passed authentication",
                f"Headers claim {', '.join(f'{k}=pass' for k in passed)} but also "
                f"{', '.join(f'{k}={results[k]}' for k in failed)}.",
                "Unresolved: these are claims in uploaded headers and were not independently verified.",
                {ev_id}, [o["id"] for o in claims]))

    # CON-004: a suspicious attachment exists, endpoint records exist, none shows it running.
    flagged_att = [o for o in ctx.attachments()
                   if any(f["rule_id"] == "R-EMAIL-002" and o["id"] in f["observation_ids"] for f in ctx.findings)
                   or any(h["rule_id"] == "R-IOC-001" and h["description"].find(o["detail"].get("sha256", "?")) >= 0
                          for h in ctx.findings)]
    endpoint = ctx.kind("endpoint_event")
    for att in flagged_att:
        stem = att["value"].lower().split(".")[0]
        if endpoint and not any(stem and stem in (e["detail"].get("process") or "") for e in endpoint):
            out.append(_record(
                "CON-004", "unconfirmed", f"The attachment '{att['value']}' was run on an endpoint",
                f"Endpoint records exist, but none shows a process named like '{att['value']}'.",
                "Unconfirmed: possible exposure; execution is not shown.",
                {att["evidence_id"]} | {e["evidence_id"] for e in endpoint},
                [att["id"]] + [e["id"] for e in endpoint]))

    # CON-005: a DNS lookup for an email URL domain is recorded, but no connection is tied to it.
    for domain in sorted(ctx.email_domains()):
        lookups = [o for o in ctx.kind("dns_query") if o["value"] == domain]
        tied = [o for o in ctx.kind("network_connection")
                if (o["detail"].get("dns_query") or "").lower() == domain and o["detail"].get("dst_port") != 53]
        if lookups and not tied:
            out.append(_record(
                "CON-005", "unconfirmed", f"A user visited {domain}",
                f"A DNS lookup for {domain} is recorded, but no connection record is tied to that domain.",
                "Unconfirmed: a lookup does not show the page was loaded.",
                {o["evidence_id"] for o in lookups} | ctx.email_evidence,
                [o["id"] for o in lookups]))

    # CON-006: a success followed failures, and nothing shows whose success it was.
    for f in ctx.find("R-AUTH-002", "R-AUTH-003"):
        o = [obs_by_id[i] for i in f["observation_ids"] if i in obs_by_id]
        if o:
            out.append(_record(
                "CON-006", "unconfirmed", f"The success after the failures belongs to someone other than the owner",
                f"{f['title']}. No record says who completed the sign-in.",
                "Unconfirmed: the pattern fits a takeover; ownership of the success is not shown.",
                set(f["evidence_ids"]), [x["id"] for x in o]))

    for n, rec in enumerate(out, start=1):
        rec["id"] = f"CT-{n:03d}"
    return out

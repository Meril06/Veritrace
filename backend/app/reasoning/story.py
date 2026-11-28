"""Attack Story: an evidence-linked timeline.

Every entry carries one label:
  Observed     a recorded source says so directly.
  Inferred     derived from correlations between records; the link is a judgement.
  Unverified   suspected or implied but not confirmed; shown so nothing is silently assumed.
  Contradicted two records disagree.

Entries are templated from stored rows. No text is generated freely, so no entry can say
more than the rows behind it.
"""
from .context import ALLOWED, Ctx


def _t(ts: str | None) -> str:
    return ts.replace("T", " ").replace("Z", " UTC") if ts else "unknown time"


def build(ctx: Ctx, contradictions: list[dict], debt: list[dict]) -> list[dict]:
    entries: list[dict] = []
    by_id = ctx.obs_by_id()

    def ordered(ids) -> list[str]:
        """Observation ids earliest first, so the first one carries the entry's timestamp."""
        return sorted((i for i in ids if i in by_id), key=lambda i: (by_id[i]["ts"] is None, by_id[i]["ts"] or "", i))

    def add(ts, title, statement, label, evidence_ids, obs_ids=(), finding_ids=(), corr_ids=(), basis="",
            time_basis=None):
        """time_basis: 'observed' (the record carries this time), 'inferred' (borrowed from a related record)
        or 'none' (no time is known)."""
        tb = time_basis or ("observed" if ts else "none")
        certainty = {"Observed": "Directly recorded", "Inferred": "Inferred from links between records",
                     "Unverified": "Not established", "Contradicted": "Records disagree"}[label]
        entries.append({"ts": ts, "event": title, "certainty": certainty, "time_basis": tb,
                        "title": title, "statement": statement, "label": label,
                        "evidence_ids": sorted(set(evidence_ids)), "observation_ids": list(obs_ids),
                        "finding_ids": list(finding_ids), "correlation_ids": list(corr_ids), "basis": basis})

    email_ev = ctx.email_evidence
    flagged_obs: set[str] = set()
    for f in ctx.findings:
        if f["rule_id"] in ("R-NET-001", "R-END-001"):
            flagged_obs.update(f["observation_ids"])
    temporal_obs = set()
    for c in ctx.corr:
        if c["link_type"] == "temporal":
            temporal_obs.update({c["obs_a"], c["obs_b"]})

    # Emails
    for o in ctx.email_obs:
        fs = [f for f in ctx.find("R-EMAIL-001", "R-EMAIL-002", "R-EMAIL-003", evidence_ids={o["evidence_id"]})]
        d = o["detail"]
        signs = ("Rule checks found: " + "; ".join(sorted({f['title'].lower() for f in fs})) + ". ") if fs else \
            "No rule-based warning signs were found. "
        add(o["ts"], "Email received",
            f"An email from {d.get('from_address') or 'an unknown sender'} with subject "
            f"“{d.get('subject') or '(none)'}” was recorded. {signs}"
            "This does not show that anyone acted on it.", "Observed", {o["evidence_id"]}, [o["id"]],
            [f["id"] for f in fs], basis="email headers")

    # Suspicious URLs and attachments in the email
    for u in ctx.email_urls():
        fs = [f for f in ctx.findings if f["rule_id"] in ("R-URL-001",) and u["id"] in f["observation_ids"]]
        host = u["detail"].get("host")
        ioc = [f for f in ctx.find("R-IOC-001", evidence_ids={u["evidence_id"]}) if host and host in f["description"]]
        if fs or ioc:
            em = next((e for e in ctx.email_obs if e["evidence_id"] == u["evidence_id"]), None)
            email_ts = em["ts"] if em else None
            add(email_ts, "URL in the email",
                f"The email contains {u['value']}. "
                + ("; ".join(sorted({f['title'] for f in fs + ioc})) + ". ")
                + "The URL was parsed only. VERITRACE did not visit it.", "Observed", {u["evidence_id"]},
                ([em["id"]] if em else []) + [u["id"]], [f["id"] for f in fs + ioc],
                basis="URL structure rules and local list", time_basis="inferred" if email_ts else None)
    for a in ctx.attachments():
        fs = [f for f in ctx.findings if f["rule_id"] in ("R-EMAIL-002", "R-IOC-001")
              and (a["id"] in f["observation_ids"] or a["detail"].get("sha256", "?") in f["description"])]
        em = next((e for e in ctx.email_obs if e["evidence_id"] == a["evidence_id"]), None)
        email_ts = em["ts"] if em else None
        ran = any(c["rule_id"] == "CON-004" and a["id"] in c["observation_ids"] for c in contradictions)
        add(email_ts, "Attachment in the email",
            f"The email carries '{a['value']}' (SHA-256 {a['detail'].get('sha256', '')[:12]}…). "
            + (("; ".join(sorted({f['title'] for f in fs})) + ". ") if fs else "")
            + "It was hashed from the message bytes and not opened."
            + (" No endpoint record shows it running." if ran else ""),
            "Observed", {a["evidence_id"]}, ([em["id"]] if em else []) + [a["id"]], [f["id"] for f in fs],
            basis="attachment hash and name rules", time_basis="inferred" if email_ts else None)

    # DNS lookups of the email's domains
    domains = ctx.email_domains()
    for o in ctx.kind("dns_query"):
        if o["value"] in domains:
            listed = any(f["rule_id"] == "R-IOC-001" and o["value"] in f["description"] for f in ctx.findings)
            add(o["ts"], "DNS lookup for the email's domain",
                f"A DNS lookup for {o['value']} was recorded on {o['detail'].get('device') or 'an unknown device'}."
                + (" The domain is on the local synthetic list." if listed else "")
                + " A lookup does not show the page was loaded.", "Observed", {o["evidence_id"]}, [o["id"]],
                [f["id"] for f in ctx.findings if f["rule_id"] == "R-IOC-001" and o["value"] in f["description"]],
                basis="network log")

    # Connections to listed addresses, grouped
    groups: dict[tuple, list[dict]] = {}
    for f in ctx.find("R-NET-001"):
        for oid in f["observation_ids"]:
            o = by_id.get(oid)
            if o:
                groups.setdefault((o["detail"].get("dst_ip"), o["detail"].get("outcome")), []).append((o, f))
    for (dst, outcome), rows in sorted(groups.items(), key=lambda kv: str(kv[0])):
        # include every connection to the same destination and outcome, not only the flagged one
        same = [o for o in ctx.kind("network_connection")
                if o["detail"].get("dst_ip") == dst and o["detail"].get("outcome") == outcome]
        same.sort(key=lambda o: (o["ts"] is None, o["ts"] or "", o["id"]))
        times = [o["ts"] for o in same if o["ts"]]
        span = _t(times[0]) if len(set(times)) <= 1 else f"{_t(times[0])} and {_t(times[-1])}"
        add(times[0] if times else None, "Connection to a listed address",
            f"{len(same)} connection(s) to {dst} are recorded between {span}; recorded outcome: "
            f"{outcome or 'not recorded'}. A recorded connection does not show what data, if any, was exchanged.",
            "Observed", {o["evidence_id"] for o in same}, [o["id"] for o in same][:5],
            sorted({f["id"] for _, f in rows}), basis="network log and local list")

    # Endpoint events that matter
    for o in ctx.kind("endpoint_event"):
        if o["id"] in flagged_obs or o["id"] in temporal_obs:
            fs = [f["id"] for f in ctx.findings if o["id"] in f["observation_ids"]]
            d = o["detail"]
            add(o["ts"], "Endpoint event",
                f"{o['value']} on {d.get('device') or 'an unknown device'}"
                + (f" (started by {d['parent']})" if d.get("parent") else "")
                + ". This is a recorded event; it does not show intent.", "Observed", {o["evidence_id"]},
                [o["id"]], fs, basis="endpoint log")

    # Inferred links: activity tied to the email by shared user/device plus timing
    if email_ev:
        email_first = ctx.email_ts
        for ev in sorted(ctx.linked_evidence(email_ev)):
            links = [c for c in ctx.corr if {c["evidence_a"], c["evidence_b"]} & {ev}
                     and {c["evidence_a"], c["evidence_b"]} & email_ev]
            kinds = sorted({c["link_type"] for c in links})
            if not {"contextual", "temporal"} & set(kinds):
                continue
            later = [o for o in ctx.obs if o["evidence_id"] == ev and o["ts"] and email_first and o["ts"] >= email_first
                     and o["kind"] in ("network_connection", "dns_query", "endpoint_event")]
            if not later:
                continue
            first = min(later, key=lambda o: o["ts"])
            keys = sorted({c["link_key"] for c in links if c["link_type"] == "contextual"})
            add(first["ts"], "Later activity linked to the email",
                f"Records in {ev} share {', '.join(keys) if keys else 'timing'} with the email and fall within the "
                "correlation window. This links the records. It does not show the email caused them.",
                "Inferred", {ev} | email_ev, [first["id"]], [], [c["id"] for c in links],
                basis="contextual and temporal correlation rules")

    # Sign-in findings (sign-in investigations)
    for f in ctx.findings:
        if f["rule_id"].startswith("R-AUTH-"):
            oo = ordered(f["observation_ids"])
            first = by_id[oo[0]] if oo else None
            add(first["ts"] if first else None, f["title"], f["description"], "Observed", f["evidence_ids"], oo[:5], [f["id"]],
                basis="sign-in rules")
    for f in ctx.find("R-IOC-001"):
        oo = ordered(f["observation_ids"])
        if oo and by_id[oo[0]]["kind"] == "ip" and ctx.kind("signin"):
            add(by_id[oo[0]]["ts"], "Sign-in source on the local list", f["description"], "Observed", f["evidence_ids"],
                oo[:3], [f["id"]], basis="local synthetic indicator list")

    # Contradictions
    for c in contradictions:
        if c["kind"] != "conflict":
            continue
        ids = ordered(c["observation_ids"])
        ts = by_id[ids[0]]["ts"] if ids else None
        add(ts, "Records disagree", f"{c['conflict']} {c['resolution']}", "Contradicted", c["evidence_ids"],
            ids[:5], [], [], basis=c["rule_id"])

    # Unverified: unconfirmed items and the gaps that matter most
    for c in contradictions:
        if c["kind"] == "unconfirmed":
            ids = ordered(c["observation_ids"])
            ts = None  # unconfirmed items are listed after the dated events, not placed among them
            add(ts, "Not confirmed", f"{c['claim']}: not confirmed. {c['conflict']}", "Unverified",
                c["evidence_ids"], ids[:5], [], [], basis=c["rule_id"])
    covered = [c["claim"] for c in contradictions if c["kind"] == "unconfirmed"]
    for g in [g for g in debt if g["impact"] in ("Critical", "High") and "H-A" in g["affects"]
              and not any(name in g["gap"] for name in
                          [x.split("'")[1] for x in covered if "'" in x])][:4]:
        add(None, "Not established", f"{g['gap']}. Until this is found, the story must not assume it.",
            "Unverified", g["evidence_ids"], [], [], [], basis="evidence debt")

    order = {"Email received": 0, "URL in the email": 1, "Attachment in the email": 2}
    entries.sort(key=lambda e: (e["ts"] is None, e["ts"] or "", order.get(e["title"], 5), e["title"]))
    for n, e in enumerate(entries, start=1):
        e["id"] = f"ST-{n:03d}"
    return entries

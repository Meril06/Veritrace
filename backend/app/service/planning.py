"""Rule-based response planning: which sandbox actions the stored findings justify.

Pure function of the stored findings and observations. Used by the rule planner (the always-available fallback)
and as the reference the agent's proposals are compared with. Each item is
(template, target, rationale, cited_finding_ids).
"""
Plan = list[tuple[str, str, str, list[str]]]


def plan_signin(ctx) -> Plan:
    """Account actions from sign-in findings. Only the leading takeover pattern leads to account actions."""
    wanted: Plan = []
    by_id = {o["id"]: o for o in ctx.obs}
    for f in ctx.findings:
        if f["rule_id"] == "R-IOC-001":
            for oid in f["observation_ids"]:
                o = by_id.get(oid)
                if o and o["kind"] == "ip":
                    wanted.append(("block_ip", o["value"], f"{f['id']} {f['title']}: {o['value']} is on the local indicator list "
                                   "and appears as a sign-in source.", [f["id"]]))
    strong = [f for f in ctx.findings if f["rule_id"] in ("R-AUTH-002", "R-AUTH-003", "R-AUTH-004", "R-AUTH-006")
              and f["severity"] in ("medium", "high") and not (f["rule_id"] == "R-AUTH-006" and f["severity"] == "medium")]
    users = {}
    for f in strong:
        for oid in f["observation_ids"]:
            o = by_id.get(oid)
            if o and o["kind"] == "signin" and o["detail"].get("user") and o["detail"].get("outcome") == "success":
                users.setdefault(o["detail"]["user"], f)
    for user, f in sorted(users.items()):
        wanted.append(("revoke_sessions", user, f"{f['id']} {f['title']} for {user}. Ending open sessions limits use of a "
                       "session that may not be the owner's.", [f["id"]]))
        wanted.append(("reset_password", user, f"{f['id']} {f['title']} for {user}. A reset stops further password sign-ins.", [f["id"]]))
        wanted.append(("notify_user", user, f"{user} should be told about the flagged sign-ins and asked whether they were theirs.", [f["id"]]))
    return wanted


def plan_actions(ctx, service_type: str) -> Plan:
    if service_type == "signin":
        return plan_signin(ctx)
    by_id = {o["id"]: o for o in ctx.obs}
    wanted: Plan = []
    for f in ctx.findings:
        if f["rule_id"] != "R-IOC-001":
            continue
        for oid in f["observation_ids"]:
            o = by_id.get(oid)
            tpl = {"domain": "block_domain", "ip": "block_ip", "file_hash": "quarantine_file"}.get(o["kind"]) if o else None
            if tpl:
                wanted.append((tpl, o["value"], f"{f['id']} {f['title']}: {o['kind']} {o['value']} matches the local indicator list.", [f["id"]]))
    ioc_findings: dict[str, str] = {}
    for f in ctx.findings:
        if f["rule_id"] == "R-IOC-001":
            for oid in f["observation_ids"]:
                o = by_id.get(oid)
                if o and o["kind"] == "domain":
                    ioc_findings.setdefault(o["value"].lower(), f["id"])
    ioc_domains = set(ioc_findings)
    for o in ctx.obs:
        if o["kind"] == "url" and str(o["detail"].get("host", "")).lower() in ioc_domains:
            wanted.append(("block_url", o["value"], f"The link points to {o['detail']['host']}, a listed indicator.",
                           [ioc_findings[str(o["detail"]["host"]).lower()]]))
        if o["kind"] == "email_address" and o["detail"].get("role") in ("from", "reply_to") \
                and o["value"].lower().split("@")[-1] in ioc_domains:
            wanted.append(("block_sender", o["value"], f"{o['value']} ({o['detail']['role']}) is on a listed indicator domain.",
                           [ioc_findings[o["value"].lower().split("@")[-1]]]))
    users = sorted({o["value"] for o in ctx.obs if o["kind"] == "user"})
    if users:
        email_f = [f for f in ctx.findings if f["rule_id"].startswith(("R-EML", "R-MAIL", "R-AUTH")) or "email" in f["title"].lower()]
        if email_f:
            wanted.append(("notify_user", users[0], f"Email findings were recorded and {users[0]} appears in the logs.",
                           [email_f[0]["id"]]))
    if service_type == "file_triage":
        wanted = [w for w in wanted if w[0] != "notify_user"] + plan_file(ctx, wanted)
    return wanted


def plan_file(ctx, already: Plan) -> Plan:
    """Quarantine the submitted file when a strong static finding names its hash: a chain, a high-severity technique
    (evasion or credential access), or a listed indicator. Common techniques alone justify no action."""
    out: Plan = []
    have = {(t, x.lower()) for t, x, *_ in already}
    for o in ctx.obs:
        if o["kind"] != "file_hash" or (o["detail"] or {}).get("role") != "submitted file":
            continue
        strong = [f for f in ctx.findings if o["id"] in f["observation_ids"]
                  and (f["rule_id"] == "R-FILE-005" or (f["rule_id"] == "R-FILE-004" and f["severity"] == "high")
                       or f["rule_id"] == "R-IOC-001")]
        if strong and ("quarantine_file", o["value"].lower()) not in have:
            fn = (o["detail"] or {}).get("filename", "the file")
            out.append(("quarantine_file", o["value"], f"{strong[0]['id']} {strong[0]['title']}: static checks of {fn} found a pattern "
                        "that fits a loader or malware. Quarantining holds the file while a person decides.", [f["id"] for f in strong][:3]))
    return out

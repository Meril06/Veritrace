"""Hypothesis Arena for sign-in investigations (incident category 'account').

Same fixed scoring rule as the phishing arena (see hypotheses.py): strong 3, moderate 2, weak 1, qualitative labels, no
probabilities, nothing ever "Confirmed". The five explanations keep the same IDs, so the risk score, quality gate, policy
gate and report work unchanged.

    H-A  someone other than the account owner signed in
    H-B  the sign-ins are legitimate (travel, VPN, a new device the owner uses)
    H-C  guessing attempts were made and none succeeded
    H-D  a privileged or service account was involved
    H-E  the evidence is not enough to classify
"""
from .context import Ctx
from .hypotheses import W, _item, _status, _titles

PRIVILEGED = ("admin", "svc-", "root")


def _users_of(findings, ctx):
    by_id = ctx.obs_by_id()
    return sorted({by_id[o]["detail"].get("user") or by_id[o]["value"]
                   for f in findings for o in f["observation_ids"] if o in by_id and by_id[o]["kind"] in ("signin", "user")} - {None})


def build(ctx: Ctx, contradictions: list[dict], debt: list[dict]) -> list[dict]:
    ids = lambda items: [i["id"] for i in items]  # noqa: E731
    ev_ids = ctx.evidence_ids()
    signins = ctx.kind("signin")
    log_ev = {o["evidence_id"] for o in signins}
    ev_of = lambda fs: {e for f in fs for e in f["evidence_ids"]}  # noqa: E731

    travel = ctx.find("R-AUTH-001")
    burst = ctx.find("R-AUTH-002")
    mfa_fatigue = ctx.find("R-AUTH-003")
    new_dev = ctx.find("R-AUTH-004")
    fails_only = ctx.find("R-AUTH-005")
    spray = ctx.find("R-AUTH-006")
    spray_hit = [f for f in spray if f["severity"] == "high"]
    odd_hour = ctx.find("R-AUTH-007")
    listed = ctx.find("R-IOC-001")
    listed_ips = {(o["value"]) for o in ctx.kind("ip") if any(o["id"] in f["observation_ids"] for f in listed)}
    listed_success = [o for o in signins if o["detail"].get("src_ip") in listed_ips and o["detail"].get("outcome") == "success"]
    listed_fail = [o for o in signins if o["detail"].get("src_ip") in listed_ips and o["detail"].get("outcome") != "success"]
    strong_signs = burst + mfa_fatigue + spray_hit

    by_id = ctx.obs_by_id()

    def pair_same_device(f):
        o = [by_id[i] for i in f["observation_ids"] if i in by_id and by_id[i]["kind"] == "signin"]
        return len(o) == 2 and o[0]["detail"].get("device") and o[0]["detail"].get("device") == o[1]["detail"].get("device") \
            and all(x["detail"].get("mfa") in ("passed", "not_required") for x in o)

    explained = [f for f in travel if pair_same_device(f)]
    unexplained = [f for f in travel if f not in explained]

    # ---------------- H-A: account taken over ----------------
    a_sup, a_con = [], []
    if burst:
        a_sup.append(_item(f"Repeated failed sign-ins were followed by a success: {_titles(burst)}.", W["strong"],
                           "observed", ev_of(burst), ids(burst)))
    if mfa_fatigue:
        a_sup.append(_item("Several refused or unanswered MFA prompts were followed by an approval.", W["strong"],
                           "observed", ev_of(mfa_fatigue), ids(mfa_fatigue)))
    if listed_success:
        a_sup.append(_item("A sign-in succeeded from an address on the local synthetic list.", W["strong"], "observed",
                           {o["evidence_id"] for o in listed_success}, ids(listed)))
    elif listed_fail:
        a_sup.append(_item("Sign-in attempts came from an address on the local synthetic list (none succeeded).",
                           W["weak"], "observed", {o["evidence_id"] for o in listed_fail}, ids(listed)))
    if spray_hit:
        a_sup.append(_item("An address that failed against many accounts also succeeded as one of them.", W["strong"],
                           "observed", ev_of(spray_hit), ids(spray_hit)))
    if new_dev:
        a_sup.append(_item("A success came from a country and device not seen earlier in these records.", W["moderate"],
                           "observed", ev_of(new_dev), ids(new_dev)))
    if unexplained:
        a_sup.append(_item("Successes in two countries were too close in time, on different devices or without MFA.",
                           W["moderate"], "observed", ev_of(unexplained), ids(unexplained)))
    if explained:
        a_sup.append(_item("Successes in two countries were too close in time (a VPN or proxy could explain it).",
                           W["weak"], "observed", ev_of(explained), ids(explained)))
        a_con.append(_item("The same device signed in from both countries with MFA passed, which fits a VPN better "
                           "than a second person.", W["moderate"], "observed", ev_of(explained), ids(explained)))
    if odd_hour:
        a_sup.append(_item("A success came at an unusual hour for that account.", W["weak"], "inferred", ev_of(odd_hour),
                           ids(odd_hour)))
    if signins and not (strong_signs or listed_success or new_dev or travel):
        a_con.append(_item("No sign-in rule produced a finding that points to a second person.", W["moderate"],
                           "observed", log_ev))
    if fails_only and not burst:
        a_con.append(_item("Failed sign-ins were never followed by a success.", W["moderate"], "observed", ev_of(fails_only),
                           ids(fails_only)))
    a_missing = [g["gap"] for g in debt if "H-A" in g["affects"] and g["impact"] in ("High", "Critical")]
    a_status = _status(a_sup, a_con)

    # ---------------- H-B: legitimate ----------------
    b_sup, b_con = [], []
    if explained:
        b_sup.append(_item("The two-country sign-ins used the same device and passed MFA.", W["moderate"], "observed",
                           ev_of(explained), ids(explained)))
    if signins and not listed and not strong_signs:
        b_sup.append(_item("No failed-sign-in burst, MFA fatigue pattern or listed address appears.", W["moderate"],
                           "observed", log_ev))
    if signins and all(o["detail"].get("mfa") in ("passed", "not_required", "") for o in signins if o["detail"].get("outcome") == "success"):
        if not strong_signs:
            b_sup.append(_item("Every successful sign-in passed MFA or did not need it.", W["weak"], "observed", log_ev))
    if burst or mfa_fatigue:
        b_con.append(_item("A guessing or MFA-fatigue pattern appears before a success.", W["strong"], "observed",
                           ev_of(burst + mfa_fatigue), ids(burst + mfa_fatigue)))
    if listed_success:
        b_con.append(_item("A success came from an address on the local synthetic list.", W["strong"], "observed",
                           {o["evidence_id"] for o in listed_success}, ids(listed)))
    if unexplained:
        b_con.append(_item("Successes in two countries were too close in time without a shared device.", W["moderate"],
                           "observed", ev_of(unexplained), ids(unexplained)))
    if new_dev:
        b_con.append(_item("A success came from a country and device new to these records.", W["moderate"], "observed",
                           ev_of(new_dev), ids(new_dev)))
    b_missing = [g["gap"] for g in debt if "H-B" in g["affects"]]
    b_status = _status(b_sup, b_con)

    # ---------------- H-C: attempts that failed ----------------
    c_sup, c_con = [], []
    if spray and not spray_hit:
        c_sup.append(_item("One address failed against many accounts and none of those attempts succeeded.", W["strong"],
                           "observed", ev_of(spray), ids(spray)))
    if fails_only and not burst:
        c_sup.append(_item("An account had repeated failures and no success.", W["moderate"], "observed", ev_of(fails_only),
                           ids(fails_only)))
    if listed_fail and not listed_success:
        c_sup.append(_item("Attempts from a listed address all failed.", W["moderate"], "observed",
                           {o["evidence_id"] for o in listed_fail}, ids(listed)))
    if burst or spray_hit or listed_success:
        c_con.append(_item("An attempt did succeed.", W["strong"], "observed", ev_of(burst + spray_hit) | {o["evidence_id"] for o in listed_success},
                           ids(burst + spray_hit)))
    c_status = _status(c_sup, c_con)
    c_missing = []

    # ---------------- H-D: privileged account involved ----------------
    d_sup, d_con = [], []
    flagged = burst + mfa_fatigue + new_dev + travel + spray_hit
    priv_users = [u for u in _users_of(flagged, ctx) if u.startswith(PRIVILEGED)]
    if priv_users:
        d_sup.append(_item(f"A flagged sign-in involves a privileged or service account: {', '.join(priv_users)}.",
                           W["strong"], "observed", ev_of(flagged), ids(flagged)))
    elif signins:
        d_con.append(_item("No privileged or service account appears in a flagged sign-in.", W["moderate"], "observed", log_ev))
    d_missing = ["Account role and group membership are not in the records"] if priv_users else []
    d_status = _status(d_sup, d_con)

    # ---------------- H-E: not enough to classify ----------------
    e_sup, e_con = [], []
    leading = [x for x in (a_status, b_status, c_status) if x in ("Supported", "Strongly supported")]
    if len(ctx.evidence) == 1:
        e_sup.append(_item("Only one evidence source was provided, so nothing can corroborate it.", W["moderate"],
                           "observed", ev_ids))
    if not leading:
        e_sup.append(_item("None of the takeover, legitimate or failed-attempt explanations is supported.", W["strong"],
                           "observed", ev_ids))
    if leading and len(ctx.evidence) >= 2:
        e_con.append(_item("An explanation is supported by records from more than one source.", W["strong"], "observed", ev_ids))
    e_status = _status(e_sup, e_con)

    def note(status, missing, subject):
        if subject == "H-E" and status in ("Supported", "Strongly supported"):
            return "More evidence is needed before this incident can be classified."
        if status in ("Supported", "Strongly supported") and missing:
            return f"{status}, not confirmed: {missing[0].lower()}."
        if status in ("Supported", "Strongly supported"):
            return f"{status}. Support is not proof; the user has not confirmed or denied these sign-ins."
        if status == "Unresolved":
            return "Evidence does not settle this either way."
        if status == "Contradicted":
            return "Contradicting evidence outweighs support."
        return f"No support found for this explanation ({subject})."

    hyps = [
        {"id": "H-A", "title": "Someone other than the account owner signed in",
         "statement": "The sign-in records show patterns that fit a takeover, such as guessing, MFA fatigue or a new place and device.",
         "support": a_sup, "contradict": a_con, "missing": a_missing, "status": a_status},
        {"id": "H-B", "title": "The sign-ins were legitimate",
         "statement": "The records fit ordinary behaviour such as travel, a VPN or a known device.",
         "support": b_sup, "contradict": b_con, "missing": b_missing, "status": b_status},
        {"id": "H-C", "title": "Guessing attempts were made and none succeeded",
         "statement": "Repeated failures or a spray from one address were recorded, with no successful sign-in from it.",
         "support": c_sup, "contradict": c_con, "missing": c_missing, "status": c_status},
        {"id": "H-D", "title": "A privileged or service account was involved",
         "statement": "A flagged sign-in belongs to an account with elevated rights.",
         "support": d_sup, "contradict": d_con, "missing": d_missing, "status": d_status},
        {"id": "H-E", "title": "The evidence is not enough to classify the incident",
         "statement": "The available records do not settle what happened.",
         "support": e_sup, "contradict": e_con, "missing": [], "status": e_status},
    ]
    for h in hyps:
        h["support_score"] = sum(i["weight"] for i in h["support"])
        h["contradict_score"] = sum(i["weight"] for i in h["contradict"])
        h["status_note"] = note(h["status"], h["missing"], h["id"])
    return hyps

"""Hypothesis Arena.

Competing explanations are scored with a fixed, visible rule and given a qualitative label.
There are no probabilities: the evidence here cannot support calibrated numbers.

    weights: strong = 3, moderate = 2, weak = 1
    status:  Strongly supported  support >= 6, contradiction <= 1, at least one strong item
             Supported           support - contradiction >= 2
             Contradicted        contradiction >= support, and some support exists
             Rejected            no support, only contradiction
             Unresolved          otherwise, or nothing either way

No hypothesis is ever labelled "Confirmed". Confirmation needs evidence this stage cannot see.
"""
from .context import Ctx

SCORING = {"weights": {"strong": 3, "moderate": 2, "weak": 1},
           "labels": ["Strongly supported", "Supported", "Unresolved", "Contradicted", "Rejected"],
           "note": "Rule-based labels, not probabilities."}
W = SCORING["weights"]


def _item(text, weight, basis, evidence_ids=(), finding_ids=(), correlation_ids=(), contradiction_ids=()):
    return {"text": text, "weight": weight, "basis": basis, "evidence_ids": sorted(set(evidence_ids)),
            "finding_ids": list(finding_ids), "correlation_ids": list(correlation_ids),
            "contradiction_ids": list(contradiction_ids)}


def _status(support: list[dict], contra: list[dict]) -> str:
    s, c = sum(i["weight"] for i in support), sum(i["weight"] for i in contra)
    if s == 0 and c == 0:
        return "Unresolved"
    if s == 0:
        return "Rejected"
    if c >= s:
        return "Contradicted"
    if s >= 6 and c <= 1 and any(i["weight"] == W["strong"] for i in support):
        return "Strongly supported"
    if s - c >= 2:
        return "Supported"
    return "Unresolved"


def _titles(findings: list[dict]) -> str:
    seen, out = set(), []
    for f in findings:
        t = f["title"].lower()
        if t not in seen:
            seen.add(t)
            out.append(t)
    return "; ".join(out)


def build(ctx: Ctx, contradictions: list[dict], debt: list[dict]) -> list[dict]:
    if ctx.incident.get("category") == "malware":
        from . import hypotheses_file
        return hypotheses_file.build(ctx, contradictions, debt)
    if ctx.incident.get("category") == "account":
        from . import hypotheses_account
        return hypotheses_account.build(ctx, contradictions, debt)
    email_ev = ctx.email_evidence
    has_email = bool(email_ev)
    ids = lambda items: [i["id"] for i in items]  # noqa: E731

    email_risk = ctx.find("R-EMAIL-001", "R-EMAIL-002", "R-EMAIL-003", "R-URL-001", evidence_ids=email_ev,
                          min_severity="low")
    email_ioc = ctx.find("R-IOC-001", evidence_ids=email_ev)
    direct = [c for c in ctx.links_between(email_ev, ("direct",))] if has_email else []
    contextual = [c for c in ctx.links_between(email_ev, ("contextual",))] if has_email else []
    temporal = [c for c in ctx.links_between(email_ev, ("temporal",))] if has_email else []
    listed = ctx.find("R-NET-001")
    listed_allowed = [f for f in listed if f["severity"] == "high"]
    listed_blocked = [f for f in listed if f["severity"] != "high"]
    mail_child = ctx.find("R-END-001")
    ioc_all = ctx.find("R-IOC-001")
    medium_plus = ctx.find("R-EMAIL-001", "R-EMAIL-002", "R-EMAIL-003", "R-URL-001", "R-END-001", "R-FILE-003",
                           min_severity="medium")
    claims = {(o["detail"].get("mechanism")): o["detail"].get("result") for o in ctx.kind("auth_claim")}
    auth_fail = [k for k, v in claims.items() if v in ("fail", "softfail")]
    auth_pass_all = bool(claims) and all(v == "pass" for v in claims.values())
    c_before = [c for c in contradictions if c["rule_id"] == "CON-001"]
    uncommon_port = ctx.find("R-NET-002")

    # ---------------- H-A: malicious chain ----------------
    a_sup, a_con = [], []
    if has_email:
        if email_risk:
            a_sup.append(_item(f"The email shows rule-based warning signs: {_titles(email_risk)}.", W["moderate"],
                               "observed", email_ev, ids(email_risk)))
        if email_ioc:
            a_sup.append(_item("An indicator in the email matches the local synthetic list.", W["moderate"],
                               "observed", email_ev, ids(email_ioc)))
        suspicious_start = bool(email_risk or email_ioc)  # a link only matters if what it links is suspicious
        if direct and suspicious_start:
            keys = sorted({c["link_key"].split(":", 1)[1] for c in direct})
            a_sup.append(_item(f"The same indicator appears in the email and in other records: {', '.join(keys)}.",
                               W["strong"], "observed", {e for c in direct for e in (c["evidence_a"], c["evidence_b"])},
                               [], ids(direct)))
        if (contextual or temporal) and suspicious_start:
            a_sup.append(_item("Records for the same user or device fall close in time to the email.", W["moderate"],
                               "inferred", {e for c in contextual + temporal for e in (c["evidence_a"], c["evidence_b"])},
                               [], ids(contextual + temporal)))
    if listed_allowed:
        a_sup.append(_item("A connection to an address on the local list is recorded as allowed.", W["strong"],
                           "observed", {e for f in listed_allowed for e in f["evidence_ids"]}, ids(listed_allowed)))
    elif listed_blocked:
        a_sup.append(_item("A connection to an address on the local list was attempted, and was blocked.",
                           W["weak"], "observed", {e for f in listed_blocked for e in f["evidence_ids"]},
                           ids(listed_blocked)))
    if mail_child:
        a_sup.append(_item("A process was started by a mail client.", W["moderate"], "observed",
                           {e for f in mail_child for e in f["evidence_ids"]}, ids(mail_child)))
    if not has_email and ioc_all:
        a_sup.append(_item("Recorded indicators match the local synthetic list.", W["moderate"], "observed",
                           {e for f in ioc_all for e in f["evidence_ids"]}, ids(ioc_all)))

    if c_before:
        a_con.append(_item("Related activity is dated before the email, which does not fit the email causing it.",
                           W["strong"], "observed", {e for c in c_before for e in c["evidence_ids"]}, [], [],
                           ids(c_before)))
    if auth_pass_all:
        a_con.append(_item("The uploaded headers claim SPF, DKIM and DMARC all passed.", W["weak"], "observed",
                           email_ev))
    if listed and not listed_allowed:
        a_con.append(_item("Every recorded connection to a listed address was blocked.", W["moderate"], "observed",
                           {e for f in listed for e in f["evidence_ids"]}, ids(listed)))

    a_missing = [g["gap"] for g in debt if "H-A" in g["affects"] and g["impact"] in ("High", "Critical")]
    a_status = _status(a_sup, a_con)

    # ---------------- H-B: legitimate behaviour ----------------
    b_sup, b_con = [], []
    if auth_pass_all:
        b_sup.append(_item("The uploaded headers claim SPF, DKIM and DMARC all passed.", W["moderate"], "observed",
                           email_ev))
    if not ioc_all and ctx.obs:
        b_sup.append(_item("No indicator matches the local synthetic list.", W["moderate"], "observed",
                           ctx.evidence_ids()))
    if not medium_plus and not listed:
        b_sup.append(_item("No rule produced a medium or high finding.", W["weak"], "observed", ctx.evidence_ids()))
    if ctx.kind("network_connection") and not uncommon_port:
        b_sup.append(_item("Recorded connections use common ports.", W["weak"], "observed",
                           {o["evidence_id"] for o in ctx.kind("network_connection")}))
    if ioc_all:
        b_con.append(_item("Indicators match the local synthetic list.", W["strong"], "observed",
                           {e for f in ioc_all for e in f["evidence_ids"]}, ids(ioc_all)))
    if listed_allowed:
        b_con.append(_item("A connection to a listed address is recorded as allowed.", W["strong"], "observed",
                           {e for f in listed_allowed for e in f["evidence_ids"]}, ids(listed_allowed)))
    risky = ctx.find("R-EMAIL-001", "R-EMAIL-002", "R-EMAIL-003", min_severity="medium")
    if risky:
        b_con.append(_item(f"The email shows: {_titles(risky)}.", W["moderate"], "observed",
                           {e for f in risky for e in f["evidence_ids"]}, ids(risky)))
    if mail_child:
        b_con.append(_item("A process was started by a mail client.", W["moderate"], "observed",
                           {e for f in mail_child for e in f["evidence_ids"]}, ids(mail_child)))
    b_missing = [g["gap"] for g in debt if "H-B" in g["affects"]]
    b_status = _status(b_sup, b_con)

    # ---------------- H-C: unrelated events ----------------
    c_sup, c_con = [], []
    multi = len(ctx.evidence) >= 2
    if has_email and multi:
        if not direct:
            c_sup.append(_item("No indicator is shared between the email and the other records.", W["moderate"],
                               "observed", ctx.evidence_ids()))
        if (contextual or temporal) and not direct:
            c_sup.append(_item("Only user, device or timing links connect the evidence.", W["weak"], "inferred",
                               {e for c in contextual + temporal for e in (c["evidence_a"], c["evidence_b"])},
                               [], ids(contextual + temporal)))
    if c_before:
        c_sup.append(_item("Related activity is dated before the email.", W["moderate"], "observed",
                           {e for c in c_before for e in c["evidence_ids"]}, [], [], ids(c_before)))
    if direct:
        c_con.append(_item("The same indicator appears in more than one evidence item.", W["strong"], "observed",
                           {e for c in direct for e in (c["evidence_a"], c["evidence_b"])}, [], ids(direct)))
    if contextual:
        c_con.append(_item("The same user or device appears in more than one evidence item.", W["moderate"],
                           "inferred", {e for c in contextual for e in (c["evidence_a"], c["evidence_b"])}, [],
                           ids(contextual)))
    c_missing = [] if multi else ["Not testable: only one evidence item"]
    c_status = _status(c_sup, c_con) if multi else "Unresolved"

    # ---------------- H-D: legitimate sender compromised ----------------
    d_sup, d_con = [], []
    sender_listed = False
    for o in ctx.email_obs:
        dom = (o["detail"].get("from_address") or "").rsplit("@", 1)[-1].lower()
        sender_listed = sender_listed or bool(dom and any(dom in f["description"].lower() for f in ioc_all))
    harmful = bool(email_risk or email_ioc or listed_allowed or mail_child)
    if has_email:
        if auth_pass_all and harmful:
            d_sup.append(_item("The headers claim the sender passed authentication, yet the content or later "
                               "activity shows warning signs.", W["moderate"], "observed", email_ev))
        if not (email_risk or email_ioc):
            d_con.append(_item("The email itself shows nothing suspicious.", W["moderate"], "observed", email_ev))
        if sender_listed:
            d_con.append(_item("The sender's own domain is on the local synthetic list, so the sender is not a "
                               "legitimate account that was taken over.", W["strong"], "observed", email_ev,
                               ids([f for f in ioc_all if set(f["evidence_ids"]) & email_ev])))
        if auth_fail:
            d_con.append(_item("The headers report failed authentication, which fits spoofing better than a "
                               "genuine account being abused.", W["moderate"], "observed", email_ev))
    d_missing = ["Sender-side account records (sign-ins, forwarding rules) are not available"] if d_sup else []
    d_status = _status(d_sup, d_con) if has_email else "Unresolved"

    # ---------------- H-E: insufficient evidence to classify ----------------
    e_sup, e_con = [], []
    leading = [x for x in (a_status, b_status) if x in ("Supported", "Strongly supported")]
    if len(ctx.evidence) == 1:
        e_sup.append(_item("Only one evidence source was provided, so nothing can corroborate it.", W["moderate"],
                           "observed", ctx.evidence_ids()))
    if not leading:
        e_sup.append(_item("Neither the malicious nor the legitimate explanation is supported.", W["strong"],
                           "observed", ctx.evidence_ids()))
    if leading and len(ctx.evidence) >= 2:
        e_con.append(_item("An explanation is supported by records from more than one source.", W["strong"],
                           "observed", ctx.evidence_ids()))
    e_status = _status(e_sup, e_con)

    def note(status, missing, subject):
        if subject == "H-E" and status in ("Supported", "Strongly supported"):
            return "More evidence is needed before this incident can be classified."
        if status in ("Supported", "Strongly supported") and missing:
            return f"{status}, not confirmed: {missing[0].lower()}."
        if status in ("Supported", "Strongly supported"):
            return f"{status}. Support is not proof; provenance is unverified."
        if status == "Unresolved":
            return "Evidence does not settle this either way."
        if status == "Contradicted":
            return "Contradicting evidence outweighs support."
        return f"No support found for this explanation ({subject})."

    hyps = [
        {"id": "H-A", "title": "A malicious chain led to the suspicious activity",
         "statement": "Suspicious email or indicators were followed by related suspicious activity.",
         "support": a_sup, "contradict": a_con, "missing": a_missing, "status": a_status},
        {"id": "H-B", "title": "The activity was legitimate",
         "statement": "The recorded activity is ordinary user or system behaviour.",
         "support": b_sup, "contradict": b_con, "missing": b_missing, "status": b_status},
        {"id": "H-C", "title": "The events are unrelated",
         "statement": "The records were correlated by coincidence and do not describe one incident.",
         "support": c_sup, "contradict": c_con, "missing": c_missing, "status": c_status},
        {"id": "H-D", "title": "A legitimate sender was compromised",
         "statement": "A genuine sender account or system was abused to send harmful content.",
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

"""Claim Check: test a statement against recorded evidence.

Rule-based, so it only judges the claim types it has rules for. For anything else it says
"Cannot assess" rather than guessing. Each rule decides from stored observations and findings.

Verdicts, worst first: Contradicted, Unsupported, Overstated, Partly supported, Supported.
"""
import re

from .context import ALLOWED, BLOCKED, Ctx

CERTAINTY = ("definitely", "certainly", "confirmed", "proven", "proves", "undoubtedly", "without doubt",
             "100%", "clearly", "obviously", "beyond doubt")
WORST = ["Contradicted", "Unsupported", "Overstated", "Partly supported", "Supported"]
CREDENTIAL_WORDS = ("login", "logon", "credential", "password", "signin", "sign-in", "auth")

R = re.compile
PATTERNS = {
    "credential_theft": R(r"(steal|stole|stolen|harvest|captur|compromis|phish)\w*\W+(?:\w+\W+){0,4}"
                          r"(credential|password|account)|(credential|password)s?\W+(?:\w+\W+){0,3}"
                          r"(stolen|compromised|leaked|harvested|captured|taken)", re.I),
    "execution": R(r"(malware|payload|attachment|file|program|executable)\W+(?:\w+\W+){0,3}"
                   r"(execut|ran\b|run\b|launch|detonat|infect)|(infect|compromis)\w*\W+(?:\w+\W+){0,3}"
                   r"(endpoint|device|host|machine|laptop|computer)|(endpoint|device|host|machine|laptop|computer)"
                   r"\W+(?:\w+\W+){0,3}(infect|compromis)", re.I),
    "url_access": R(r"(click|visit|open|access|brows|follow)\w*\W+(?:\w+\W+){0,4}(link|url|site|website|page|domain)",
                    re.I),
    "exfiltration": R(r"exfiltrat|data\W+(?:\w+\W+){0,2}(stolen|leak|sent out|uploaded|taken)|"
                      r"stole\W+(?:\w+\W+){0,2}data", re.I),
    "phishing": R(r"phish|suspicious email|malicious email|scam email", re.I),
    "malicious_connection": R(r"(connect|communicat|beacon|call|reach)\w*\W+(?:\w+\W+){0,5}"
                              r"(c2|c&c|command|malicious|attacker|listed|suspicious)", re.I),
    "blocked": R(r"\b(blocked|denied|dropped)\b", re.I),
    "resolved": R(r"\b(resolved|contained|remediated|mitigated|neutrali[sz]ed|eradicated)\b", re.I),
    "attribution": R(r"\bapt\b|nation[- ]state|attribut|threat actor", re.I),
    "full_compromise": R(r"(fully|completely|entirely|totally)\W+(?:\w+\W+){0,2}compromis|"
                         r"network\W+(?:\w+\W+){0,2}compromis|domain admin", re.I),
}


def _part(kind, verdict, why, evidence_ids=(), missing=(), correction=""):
    return {"type": kind, "verdict": verdict, "why": why, "evidence_ids": sorted(set(evidence_ids)),
            "missing": list(missing), "correction": correction}


def _check_type(kind: str, ctx: Ctx) -> dict:
    email_ev = ctx.email_evidence
    if kind == "credential_theft":
        cred = [o for o in ctx.kind("endpoint_event") if any(w in o["value"].lower() for w in CREDENTIAL_WORDS)]
        lead = "A suspicious email was identified. " if email_ev else ""
        if not cred:
            return _part(kind, "Unsupported",
                         "No authentication, login or credential-submission record exists in the evidence.",
                         email_ev, ["authentication or credential-submission records"],
                         lead + "Credential theft has not been confirmed.")
        return _part(kind, "Partly supported",
                     "A login-type record exists, but a login record does not show credentials were stolen.",
                     {o["evidence_id"] for o in cred}, ["proof that the credentials were taken"],
                     "A login-type event was recorded. Credential theft has not been confirmed.")
    if kind == "execution":
        atts = ctx.attachments()
        endpoint = ctx.kind("endpoint_event")
        stems = [a["value"].lower().split(".")[0] for a in atts]
        match = [e for e in endpoint if any(s and s in (e["detail"].get("process") or "") for s in stems)]
        if match:
            return _part(kind, "Supported", "An endpoint record shows a process named like the attachment.",
                         {e["evidence_id"] for e in match})
        child = ctx.find("R-END-001")
        if child:
            return _part(kind, "Partly supported",
                         "A process was started by a mail client, but it is not tied to the attachment.",
                         {e for f in child for e in f["evidence_ids"]},
                         ["a record linking that process to the attachment"],
                         "A process was started by a mail client. It has not been tied to the attachment, and "
                         "malicious execution is not confirmed.")
        return _part(kind, "Unsupported", "No endpoint record shows the file or attachment running.", email_ev,
                     ["endpoint process records"], "A suspicious file was identified. Execution has not been shown.")
    if kind == "url_access":
        domains = ctx.email_domains()
        lookups = [o for o in ctx.kind("dns_query") if o["value"] in domains]
        tied = [o for o in ctx.kind("network_connection")
                if (o["detail"].get("dns_query") or "").lower() in domains and o["detail"].get("dst_port") != 53]
        if lookups and tied:
            return _part(kind, "Supported", "A DNS lookup and a tied connection are recorded for the domain.",
                         {o["evidence_id"] for o in lookups + tied})
        if lookups:
            return _part(kind, "Partly supported",
                         "A DNS lookup for the domain is recorded, but no connection is tied to it.",
                         {o["evidence_id"] for o in lookups}, ["a connection or proxy record for the domain"],
                         "A DNS lookup for the domain was recorded. Access to the page has not been confirmed.")
        return _part(kind, "Unsupported", "No DNS or connection record exists for the URL's domain.", email_ev,
                     ["DNS or proxy records for the domain"], "The email contains a URL. Access has not been confirmed.")
    if kind == "exfiltration":
        return _part(kind, "Unsupported", "No data-volume or upload evidence is recorded in any source.", (),
                     ["outbound data volume or upload records"], "Data exfiltration has not been shown.")
    if kind == "phishing":
        if not email_ev:
            return _part(kind, "Unsupported", "No email evidence exists.", (), ["email evidence"],
                         "No email has been analysed.")
        risk = ctx.find("R-EMAIL-001", "R-EMAIL-002", "R-EMAIL-003", "R-URL-001", "R-IOC-001",
                        evidence_ids=email_ev, min_severity="low")
        if risk:
            return _part(kind, "Supported", "The email has rule-based warning signs.", email_ev)
        return _part(kind, "Partly supported", "An email is recorded, but no rule found a warning sign in it.",
                     email_ev, [], "An email was recorded. No rule-based warning signs were found.")
    if kind == "malicious_connection":
        listed = ctx.find("R-NET-001")
        if listed:
            return _part(kind, "Supported",
                         "A connection to a listed address is recorded. The list is synthetic and local.",
                         {e for f in listed for e in f["evidence_ids"]})
        return _part(kind, "Unsupported", "No connection to a listed address is recorded.", (),
                     ["a connection to a listed address"], "No connection to a listed address was found.")
    if kind == "blocked":
        listed_obs = {x for f in ctx.find("R-NET-001") for x in f["observation_ids"]}
        conns = [o for o in ctx.kind("network_connection") if o["id"] in listed_obs]
        if not conns:
            return _part(kind, "Unsupported", "No recorded connection to a listed address shows a block.", (),
                         ["a block record"], "No block has been recorded.")
        allowed = [o for o in conns if o["detail"].get("outcome") in ALLOWED]
        if allowed:
            rows = ", ".join(str(o["detail"].get("row")) for o in allowed)
            return _part(kind, "Contradicted", f"The log records the connection as allowed (record {rows}).",
                         {o["evidence_id"] for o in allowed}, [],
                         "The connection is recorded as allowed, not blocked.")
        if all(o["detail"].get("outcome") in BLOCKED for o in conns):
            return _part(kind, "Supported", "Every recorded connection to the listed address is marked blocked.",
                         {o["evidence_id"] for o in conns})
        return _part(kind, "Partly supported", "Outcomes are mixed or not recorded.",
                     {o["evidence_id"] for o in conns})
    if kind == "resolved":
        return _part(kind, "Unsupported", "No response action has been executed and verified.", (),
                     ["a verified response outcome"], "No response has been verified, so the incident is not resolved.")
    if kind == "attribution":
        return _part(kind, "Unsupported", "No recorded source contains attribution evidence.", (),
                     ["attribution evidence"], "The actor behind this activity is unknown.")
    if kind == "full_compromise":
        return _part(kind, "Unsupported", "The evidence covers a limited set of records, not the whole environment.", (),
                     ["environment-wide evidence"], "The extent of compromise, if any, has not been established.")
    return _part(kind, "Cannot assess", "No rule exists for this claim type.")


QUALIFIER = re.compile(r"\b(not|n't|never|cannot|no)\b.{0,30}\b(confirmed|proven|established|shown|verified|"
                       r"evidence|record|indication)\b|\bunconfirmed\b|\bunverified\b|\bnot yet known\b", re.I)


def _asserted(text: str) -> str:
    """The sentences that assert something. A sentence that says something is NOT confirmed is a
    qualification, not a claim, and must not be judged as if it asserted the thing it denies."""
    sentences = [s for s in re.split(r"(?<=[.;!?])\s+", text.strip()) if s]
    return " ".join(s for s in sentences if not QUALIFIER.search(s))


def check_claim(text: str, ctx: Ctx) -> dict:
    full = text
    text = _asserted(text)
    if not text.strip():
        return {"verdict": "Supported", "claim_types": [], "certainty_language": [], "parts": [],
                "evidence_ids": [], "missing": [],
                "explanation": "This statement only records what is not established. It asserts nothing beyond "
                               "the evidence.", "suggested_correction": ""}
    lowered = text.lower()
    certainty = [w for w in CERTAINTY if w in lowered]
    parts = [_check_type(k, ctx) for k, pat in PATTERNS.items() if pat.search(text)]
    if not parts:
        return {"verdict": "Cannot assess", "claim_types": [], "certainty_language": certainty, "parts": [],
                "evidence_ids": [], "missing": [],
                "explanation": "No rule covers this kind of statement, so it is unreviewed. It is neither "
                               "supported nor rejected.",
                "suggested_correction": ""}
    if certainty:
        for p in parts:
            if p["verdict"] in ("Supported", "Partly supported"):
                p["verdict"] = "Overstated"
                p["why"] += (f" The wording ({', '.join(certainty)}) is stronger than rule-based evidence with "
                             "unverified provenance allows.")
                p["correction"] = p["correction"] or "State what the records show without certainty language."
    verdict = min((p["verdict"] for p in parts if p["verdict"] in WORST), key=WORST.index,
                  default="Cannot assess")
    return {
        "verdict": verdict, "claim_types": [p["type"] for p in parts], "certainty_language": certainty,
        "parts": parts, "evidence_ids": sorted({e for p in parts for e in p["evidence_ids"]}),
        "missing": sorted({m for p in parts for m in p["missing"]}),
        "explanation": " ".join(p["why"] for p in parts),
        "suggested_correction": " ".join(p["correction"] for p in parts if p["correction"]),
    }


RECOMMENDATION = re.compile(r"\b(should|recommend(?:ed)?|must|ought to|need to|needs to|advise|"
                            r"please|we will|we should)\b|^\s*(block|isolate|quarantine|reset|notify|disable)\b", re.I)
OBSERVATION_TYPES = {"malicious_connection", "blocked"}


def classify(text: str, result: dict) -> str:
    """observation: restates what a record shows. inference: draws a conclusion from records.
    recommendation: proposes an action; it is judged by the policy gate, not by evidence."""
    if RECOMMENDATION.search(text):
        return "recommendation"
    types = set(result.get("claim_types", []))
    if types and types <= OBSERVATION_TYPES:
        return "observation"
    return "inference"


def feedback(result: dict) -> str:
    out = f"{result['verdict']}. {result['explanation']}"
    if result.get("suggested_correction") and result["verdict"] not in ("Supported",):
        out += f" Suggested wording: {result['suggested_correction']}"
    return out

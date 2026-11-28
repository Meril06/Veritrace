"""Evidence debt: what the investigation still does not know.

Each gap says why it matters, what to do next, whether the evidence can realistically be
obtained, and whether it blocks a response action. Nothing is estimated; every gap comes
from a check against recorded observations.
"""
from .context import Ctx

IMPACT_RANK = {"Critical": 0, "High": 1, "Medium": 2}
CREDENTIAL_WORDS = ("login", "logon", "credential", "password", "signin", "sign-in", "auth")


def _gap(gap, impact, why, next_step, obtainable, blocks_action, affects, evidence_ids=()):
    return {"gap": gap, "impact": impact, "why": why, "next_step": next_step, "obtainable": obtainable,
            "blocks_action": blocks_action, "affects": list(affects), "evidence_ids": sorted(set(evidence_ids)),
            "status": "open"}


def _blueprint_fields(g: dict) -> None:
    """Names used in reports: priority, recommended evidence, whether it blocks completion."""
    g["priority"] = g["impact"]
    g["recommended_evidence"] = g["next_step"]
    g["blocks_completion"] = g["blocks_action"]
    g["related"] = list(g["affects"])


def _finish(gaps: list[dict]) -> list[dict]:
    gaps.sort(key=lambda g: (IMPACT_RANK[g["impact"]], g["gap"]))
    for n, g in enumerate(gaps, start=1):
        g["id"] = f"ED-{n:03d}"
        _blueprint_fields(g)
    return gaps


def assess_account(ctx: Ctx) -> list[dict]:
    """Gaps for a sign-in investigation. Raised only when a rule actually flagged something."""
    gaps: list[dict] = []
    log_ev = {o["evidence_id"] for o in ctx.kind("signin")}
    flagged = ctx.find("R-AUTH-001", "R-AUTH-002", "R-AUTH-003", "R-AUTH-004", "R-AUTH-006", min_severity="medium")
    by_id = ctx.obs_by_id()

    def same_device(f):
        o = [by_id[i] for i in f["observation_ids"] if i in by_id and by_id[i]["kind"] == "signin"]
        return (len(o) == 2 and o[0]["detail"].get("device") and o[0]["detail"].get("device") == o[1]["detail"].get("device")
                and all(x["detail"].get("mfa") in ("passed", "not_required") for x in o))

    # A success is implicated by these; a spray with no success, or a VPN-like pair on one device, is not.
    implicated = [f for f in flagged if f["rule_id"] in ("R-AUTH-002", "R-AUTH-003", "R-AUTH-004")
                  or (f["rule_id"] == "R-AUTH-006" and f["severity"] == "high")
                  or (f["rule_id"] == "R-AUTH-001" and not same_device(f))]
    if flagged:
        gaps.append(_gap(
            "No record of what the account did after the sign-in", "High" if implicated else "Medium",
            "Mail rules, file access, token grants or admin actions would show whether the sign-in was used harmfully.",
            "Export the identity provider's audit log or the mailbox audit log for the account from the first flagged sign-in onward.",
            True, bool(implicated), ["H-A"], log_ev))
        gaps.append(_gap(
            "The account owner has not confirmed or denied the sign-ins", "Medium",
            "Only the owner can say whether the flagged sign-ins were theirs.",
            "Ask the account owner, through a channel other than the account itself, about the flagged times and places.",
            True, False, ["H-A", "H-B"], log_ev))
    if any(f["rule_id"] == "R-AUTH-004" for f in flagged):
        gaps.append(_gap(
            "No device records for the new device", "Medium",
            "Whether the new device is managed or known cannot be told from the sign-in log.",
            "Check the device ID in the device-management inventory.", True, False, ["H-A", "H-B"], log_ev))
    if any(f["rule_id"] in ("R-AUTH-001",) for f in flagged) and not any(
            o["detail"].get("src_ip") for o in ctx.kind("signin")):
        gaps.append(_gap(
            "Source addresses are missing from the sign-in records", "Medium",
            "Without addresses, a VPN or proxy cannot be told apart from a second location.",
            "Re-export the log with the client IP column.", True, False, ["H-A", "H-B"], log_ev))
    if ctx.evidence and all(e["trust_status"] == "unverified" for e in ctx.evidence):
        gaps.append(_gap(
            "Evidence provenance is unverified", "Medium",
            "Every item was uploaded by a user. A hash shows the bytes stored, not that they are genuine.",
            "Confirm which system exported each item, and who did it.", True, False, ["H-A", "H-B", "H-C"], ctx.evidence_ids()))
    if len(ctx.evidence) == 1:
        gaps.append(_gap(
            "Only one evidence source", "Medium", "Nothing can corroborate or contradict it.",
            "Add a second source, such as the identity provider's audit log or device records.", True, False,
            ["H-A", "H-B", "H-C"], ctx.evidence_ids()))
    return _finish(gaps)


def assess_file(ctx: Ctx) -> list[dict]:
    """Gaps for a suspicious-file investigation. Raised only when a rule actually flagged something."""
    gaps: list[dict] = []
    flagged = ctx.find("R-FILE-002", "R-FILE-003", "R-FILE-004", "R-FILE-005", "R-IOC-001", min_severity="medium")
    heavy = [f for f in flagged if f["severity"] == "high" or f["rule_id"] in ("R-FILE-005", "R-IOC-001")]
    file_ev = {e["id"] for e in ctx.evidence if e.get("source_type") == "file"} or ctx.evidence_ids()
    if flagged:
        gaps.append(_gap(
            "No record of whether the file was run", "High" if heavy else "Medium",
            "Only process, script-host or network records on the receiving device show whether the file executed and what it did.",
            "Export endpoint process and network records for the device that received the file, from the time it arrived.",
            True, bool(heavy), ["H-A", "H-D"], file_ev))
        gaps.append(_gap(
            "How the file arrived is not recorded", "Medium",
            "A file sent by an unknown party is judged differently from one an administrator deployed.",
            "Say how it arrived (email, download, removable media, deployment tool) and who received or wrote it.",
            True, False, ["H-A", "H-B", "H-C"], file_ev))
    if ctx.evidence and all(e["trust_status"] == "unverified" for e in ctx.evidence):
        gaps.append(_gap(
            "Evidence provenance is unverified", "Medium",
            "Every item was uploaded by a user. A hash shows the bytes stored, not that they are the file that reached the device.",
            "Confirm which system the file was copied from, and by whom.", True, False, ["H-A", "H-B", "H-C"], ctx.evidence_ids()))
    if len(ctx.evidence) == 1:
        gaps.append(_gap(
            "Only one evidence source", "Medium", "Nothing can corroborate or contradict it.",
            "Add a second source, such as endpoint records or the delivery email.", True, False, ["H-A", "H-B", "H-C"], ctx.evidence_ids()))
    return _finish(gaps)


def assess(ctx: Ctx) -> list[dict]:
    if ctx.incident.get("category") == "malware":
        return assess_file(ctx)
    if ctx.incident.get("category") == "account":
        return assess_account(ctx)
    gaps: list[dict] = []
    email_ev = ctx.email_evidence
    has_email = bool(email_ev)
    domains = ctx.email_domains()
    flagged_email = bool(ctx.find("R-EMAIL-001", "R-EMAIL-002", "R-EMAIL-003", "R-URL-001", "R-IOC-001",
                                  evidence_ids=email_ev, min_severity="low"))

    # Email-driven gaps matter only when the email itself shows something suspicious.
    # An ordinary email with one weak signal does not create a pile of "missing evidence".
    suspicious = has_email and flagged_email

    # Credential theft cannot be assessed without authentication or login records.
    if suspicious:
        cred = [o for o in ctx.kind("endpoint_event") if any(w in o["value"].lower() for w in CREDENTIAL_WORDS)]
        if not cred:
            gaps.append(_gap(
                "No authentication or credential-submission records", "High",
                "Without them, credential theft can be neither supported nor ruled out.",
                "Obtain sign-in logs for the recipient account around the email time.",
                True, True, ["H-A"], email_ev))

    # Endpoint telemetry and attachment execution.
    if suspicious and not ctx.has_endpoint():
        gaps.append(_gap(
            "No endpoint telemetry available", "High",
            "Whether anything ran on the recipient's device is unknown.",
            "Collect process and file-event records for the affected device.", True, True, ["H-A"], email_ev))
    attachments = [o for o in ctx.attachments()
                   if any(f["rule_id"] in ("R-EMAIL-002", "R-IOC-001") and
                          (o["id"] in f["observation_ids"] or o["detail"].get("sha256", "?") in f["description"])
                          for f in ctx.findings)]
    if attachments and ctx.has_endpoint():
        for att in attachments:
            stem = att["value"].lower().split(".")[0]
            if not any(stem and stem in (e["detail"].get("process") or "") for e in ctx.kind("endpoint_event")):
                gaps.append(_gap(
                    f"No record shows '{att['value']}' running", "High",
                    "The attachment is suspicious, but execution is not shown by any endpoint record.",
                    "Search endpoint records for the attachment hash and name; check file creation events.",
                    True, True, ["H-A"], {att["evidence_id"]}))

    # URL access.
    if suspicious and domains:
        if not ctx.has_network():
            gaps.append(_gap(
                "No network or DNS telemetry available", "High",
                "Whether anyone reached the email's URL is unknown.",
                "Collect DNS and proxy logs for the recipient's device.", True, True, ["H-A"], email_ev))
        else:
            for d in sorted(domains):
                seen = [o for o in ctx.kind("dns_query") if o["value"] == d]
                if not seen:
                    gaps.append(_gap(
                        f"No DNS record for {d}", "Medium",
                        "The URL's domain is not seen in the network records provided.",
                        f"Search DNS history for {d}.", True, False, ["H-A", "H-C"], email_ev))
    if ctx.has_network() and not ctx.has_dns():
        gaps.append(_gap(
            "DNS history unavailable", "Medium",
            "Without DNS records, connections cannot be tied to domain names.",
            "Request resolver logs for the same period.", True, False, ["H-A"], set()))

    # Provenance and corroboration.
    if ctx.evidence and all(e["trust_status"] == "unverified" for e in ctx.evidence):
        gaps.append(_gap(
            "Evidence provenance is unverified", "Medium",
            "Every item was uploaded by a user. A hash shows the bytes stored, not that they are genuine.",
            "Confirm where each item was exported from, and by whom.", True, False, ["H-A", "H-B", "H-C"],
            ctx.evidence_ids()))
    if len(ctx.evidence) == 1:
        gaps.append(_gap(
            "Only one evidence source", "Medium",
            "Nothing can corroborate or contradict it.",
            "Add logs from a second source, such as network or endpoint records.", True, False,
            ["H-A", "H-B", "H-C"], ctx.evidence_ids()))
    if any(o for o in ctx.kind("auth_claim")):
        gaps.append(_gap(
            "Email authentication results are unverified claims", "Medium",
            "SPF, DKIM and DMARC values come from headers inside the uploaded file.",
            "Re-check the original message headers at the mail gateway.", True, False, ["H-A", "H-B"], email_ev))

    gaps.sort(key=lambda g: (IMPACT_RANK[g["impact"]], g["gap"]))
    for n, g in enumerate(gaps, start=1):
        g["id"] = f"ED-{n:03d}"
        _blueprint_fields(g)
        _blueprint_fields(g)
    return gaps


def escalate(gaps: list[dict], hypotheses: list[dict]) -> None:
    """A gap that blocks an action becomes Critical when the leading hypothesis leans on it."""
    h_a = next((h for h in hypotheses if h["id"] == "H-A"), None)
    if not h_a or h_a["status"] not in ("Supported", "Strongly supported"):
        return
    for g in gaps:
        if g["impact"] == "High" and g["blocks_action"]:
            g["impact"] = "Critical"
            g["why"] += " Raised to Critical because the leading hypothesis depends on it."
    gaps.sort(key=lambda g: (IMPACT_RANK[g["impact"]], g["gap"]))
    for n, g in enumerate(gaps, start=1):
        g["id"] = f"ED-{n:03d}"
        _blueprint_fields(g)

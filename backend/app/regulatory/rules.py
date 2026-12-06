"""The reporting duties this module knows about, and how a stored case maps onto them.

Sources (checked 28 Nov 2026, see docs/regulatory.md): CERT-In Directions of 28 April 2022 (report a listed cyber
incident within 6 hours of noticing it) and the DPDP Act 2023 s.8(6) with DPDP Rules 2025 r.7 (tell the Data
Protection Board and each affected Data Principal, with a detailed report to the Board within 72 hours). The
DPDP breach duty starts on 13 May 2027, so before that date the DPDP drafts are readiness material only.

Everything here is a rule over stored findings. It never reads uploaded files and never says a breach is
"confirmed": the strongest label is "likely", and a person decides.
"""
from datetime import datetime, timezone

CERT_IN_HOURS = 6
DPDP_BOARD_HOURS = 72
DPDP_IN_FORCE = datetime(2027, 5, 13, tzinfo=timezone.utc)
FMT = "%Y-%m-%dT%H:%M:%SZ"

SEV = {"info": 0, "low": 1, "medium": 2, "high": 3}
# findings that show a sign-in succeeded in a suspicious way (not merely failed)
ACCESS_RULES = ("R-AUTH-001", "R-AUTH-002", "R-AUTH-003", "R-AUTH-004")
ATTEMPT_RULES = ("R-AUTH-005", "R-AUTH-006")
EMAIL_RULES = ("R-EMAIL-001", "R-EMAIL-002", "R-EMAIL-003")
FILE_RULES = ("R-FILE-001", "R-FILE-002", "R-FILE-003", "R-FILE-004", "R-FILE-005")
EXEC_RULES = ("R-END-001",)  # a process started by a mail client: the only rule that shows something ran

ANNEX = {
    "access": "Unauthorised access of IT systems / data",
    "phishing": "Identity theft, spoofing and phishing attacks",
    "malware": "Malicious code attacks",
}


def parse(ts: str) -> datetime:
    return datetime.strptime(ts, FMT).replace(tzinfo=timezone.utc)


def fmt(d: datetime) -> str:
    """strftime does not zero-pad years below 1000 on Linux, which would give a string parse() cannot read."""
    d = d.astimezone(timezone.utc)
    return f"{d.year:04d}-{d.month:02d}-{d.day:02d}T{d.hour:02d}:{d.minute:02d}:{d.second:02d}Z"


def _best(findings: list[dict], rules: tuple[str, ...], floor: str = "medium") -> list[dict]:
    return [f for f in findings if f["rule_id"] in rules and SEV[f["severity"]] >= SEV[floor]]


def _level(fs: list[dict], leading: str | None, static_only: bool = False) -> str:
    """likely only when a high finding is backed by a leading hypothesis the reasoning rates Supported or better."""
    if not fs:
        return "not_established"
    top = max(SEV[f["severity"]] for f in fs)
    backed = leading in ("Supported", "Strongly supported")
    if top >= SEV["high"] and backed and not static_only:
        return "likely"
    return "possible"


def classify(incident: dict, findings: list[dict], leading: str | None, personal_data: str) -> dict:
    """Propose, never decide. Returns one block per regime, each with a level, its basis and a reason."""
    if leading in ("Rejected", "Contradicted"):
        why = f"The reasoning rates the malicious explanation '{leading}', so no reportable incident is established."
        return {"cert_in": {"applies": "not_established", "types": [], "basis": [], "reason": why},
                "dpdp": {"applies": "not_established", "basis": [], "reason": why, "in_force": datetime.now(timezone.utc) >= DPDP_IN_FORCE,
                         "in_force_from": "2027-05-13"},
                "leading_hypothesis": leading, "open_questions": []}
    access = _best(findings, ACCESS_RULES)
    attempts = _best(findings, ATTEMPT_RULES, "low")
    mail = _best(findings, EMAIL_RULES)
    files = _best(findings, FILE_RULES)
    ran = _best(findings, EXEC_RULES)

    reasons, kinds, basis = [], [], []
    level = "not_established"
    if access:
        lv = _level(access, leading)
        kinds.append(ANNEX["access"]); basis += access
        reasons.append("A sign-in succeeded in a way the rules flag" + ("" if lv == "likely" else "; the reasoning does not yet rate the malicious explanation Supported or better"))
        level = lv
    if mail:
        lv = _level(mail, leading)
        kinds.append(ANNEX["phishing"]); basis += mail
        reasons.append("The email carries phishing signals")
        level = max(level, lv, key=("not_established", "possible", "likely").index)
    if files:
        lv = _level(files + ran, leading, static_only=not ran)
        kinds.append(ANNEX["malware"]); basis += files + ran
        reasons.append("A script matched malicious-code patterns" + (" and a process started from a mail client" if ran else "; it was read as text and never run, so nothing shows it executed"))
        level = max(level, lv, key=("not_established", "possible", "likely").index)
    if not kinds:
        why = ("Only failed sign-in attempts are recorded, with no success; the organisation may still choose to report."
               if attempts else "No finding of medium severity or higher matches a CERT-In reportable type.")
        cert = {"applies": "not_established", "types": [], "basis": [f["id"] for f in attempts], "reason": why}
    else:
        cert = {"applies": level, "types": kinds, "basis": sorted({f["id"] for f in basis}),
                "reason": "; ".join(reasons) + "."}

    # DPDP: a personal data breach needs (a) a sign of compromise and (b) personal data on the affected account or system.
    compromised = bool(access or ran)
    if personal_data == "no":
        dpdp = {"applies": "not_established", "reason": "The organisation says no personal data was involved.", "basis": []}
    elif not compromised:
        dpdp = {"applies": "not_established", "basis": [],
                "reason": "No finding shows unauthorised access to a system or account. Receiving a phishing email or a "
                          "script that was only read as text is not, by itself, a personal data breach."}
    elif personal_data == "yes":
        dpdp = {"applies": "likely" if cert["applies"] == "likely" else "possible",
                "basis": sorted({f["id"] for f in access + ran}),
                "reason": "Access is flagged and the organisation says personal data was held there."}
    else:
        dpdp = {"applies": "possible", "basis": sorted({f["id"] for f in access + ran}),
                "reason": "Access is flagged, but the evidence does not say whether personal data was on that account or system."}
    dpdp["in_force"] = datetime.now(timezone.utc) >= DPDP_IN_FORCE
    dpdp["in_force_from"] = "2027-05-13"
    questions = []
    if compromised and personal_data == "unknown":
        questions.append("Did the affected account or system hold personal data of customers or staff?")
    return {"cert_in": cert, "dpdp": dpdp, "leading_hypothesis": leading, "open_questions": questions}


def clock(start: str, hours: int, submitted_at: str | None, now: datetime | None = None) -> dict:
    """State of one legal clock. Met/breached is fixed once a filing is recorded as submitted."""
    now = now or datetime.now(timezone.utc)
    t0 = parse(start)
    due = t0 + _hours(hours)
    end = parse(submitted_at) if submitted_at else now
    used = (end - t0).total_seconds()
    total = hours * 3600
    if submitted_at:
        state = "met" if end <= due else "breached"
    else:
        state = "on_track" if used < 0.75 * total else "at_risk" if used <= total else "breached"
    return {"starts_at": start, "due_at": fmt(due), "hours": hours, "state": state,
            "remaining_s": None if submitted_at else int((due - now).total_seconds()),
            "submitted_at": submitted_at}


def _hours(h: int):
    from datetime import timedelta
    return timedelta(hours=h)

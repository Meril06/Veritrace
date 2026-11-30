"""Customer service catalogue. A service is Available only when its workflow works end to end."""

SERVICES = [
    {"id": "phishing", "name": "Phishing Investigation & Response", "status": "available",
     "description": "Analyse a suspicious email and related evidence, weigh the explanations, identify missing evidence, "
                    "and propose approved, sandboxed remediation with verification.",
     "accepts": ".eml email, optional .csv or .json network and endpoint logs, optional .txt notes"},
    {"id": "signin", "name": "Suspicious Sign-in Investigation & Response", "status": "available",
     "description": "Analyse a sign-in log for guessing, MFA fatigue, impossible travel and new devices, weigh a takeover "
                    "against legitimate explanations, identify missing evidence, and propose approved, sandboxed account "
                    "actions with verification.",
     "accepts": ".csv or .json sign-in log (timestamp, user, outcome, src_ip, country, device, mfa), optional .txt notes"},
    {"id": "file_triage", "name": "Suspicious File Triage & Response", "status": "available",
     "description": "Statically inspect a suspicious script (never run), weigh malicious against ordinary administration, identify "
                    "missing evidence, and propose approved, sandboxed actions such as quarantining the file or blocking what it contacts.",
     "accepts": ".ps1 .js .vbs .bat .cmd .hta .sh .py script file (read as text only), optional .eml, .csv or .json logs, optional .txt notes. "
                "Compiled programs and documents are not accepted; submit their SHA-256 as an indicator instead."},
    {"id": "incident", "name": "Security Incident Investigation", "status": "coming_soon",
     "description": "Investigate evidence from security incidents and assess response options.", "accepts": ""},
]


def get(service_type: str) -> dict | None:
    return next((s for s in SERVICES if s["id"] == service_type), None)

"""Service contract: the job the service firm is being paid to complete.

Built once per request, from the catalogue entry and the evidence supplied. Every later step
(task plan, QA check 11, completion assessment) is judged against this document.
"""

# id, name, description, component, fallback, deps, required, completion criteria
PHISHING_TASKS = [
    ("T-01", "Validate uploaded evidence", "Re-hash every stored file and record integrity.", "integrity_check", None,
     [], "always", "Every file re-hashed; none tampered or missing."),
    ("T-02", "Analyze email", "Parse headers, sender, links and attachments of the suspicious email.",
     "email_analyzer", "text_extractor", ["T-01"], "email evidence", "Email analyzer run recorded, or fallback disclosed."),
    ("T-03", "Analyze URL indicators", "Parse URLs offline (never visited) and compare with the local indicator list.",
     "url_analyzer", None, ["T-01"], "URLs present", "URL analyzer run recorded."),
    ("T-04", "Analyze file metadata", "Static checks on attachment names, types and hashes.", "file_analyzer", None,
     ["T-01"], "if a file or attachment is supplied", "File analyzer run recorded, or not applicable."),
    ("T-05", "Analyze network records", "Read supplied network and endpoint logs.", "log_analyzer", "text_extractor",
     ["T-01"], "if logs are supplied", "Log analyzer run recorded, or not applicable."),
    ("T-06", "Correlate evidence", "Link records across evidence items by fixed rules.", "correlation_engine", None,
     ["T-02", "T-03", "T-04", "T-05"], "always", "Correlation run completed."),
    ("T-07", "Evaluate hypotheses", "Score five explanations against the recorded evidence.", "reasoning_engine", None,
     ["T-06"], "always", "All five hypotheses evaluated and a reasoning version stored."),
    ("T-08", "Identify missing evidence", "List evidence gaps and whether each blocks completion.", "reasoning_engine", None,
     ["T-07"], "always", "Gaps listed. Blocking gaps requested from the customer or waived in writing."),
    ("T-09", "Independent quality review", "Eleven fixed checks decide if the findings may be reported.", "qa_gate", None,
     ["T-08"], "always", "QA verdict is Report ready."),
    ("T-10", "Generate remediation plan", "Propose fixed-template actions from the findings; the policy gate decides.",
     "response_planner", None, ["T-09"], "always", "Each proposed action passed or was blocked by the policy gate."),
    ("T-11", "Approval", "A named person other than the proposer approves or rejects each action.", "human_approval",
     None, ["T-10"], "when an action needs it", "Every proposed action decided."),
    ("T-12", "Sandbox execution", "Approved actions change the sandbox state only.", "sandbox_executor", None,
     ["T-11"], "if an action was approved", "Each approved action executed or its refusal recorded."),
    ("T-13", "Verify actions", "Check sandbox state, replay evidence, check the audit chain.", "verifier", None,
     ["T-12"], "if an action was executed", "Each executed action Verified, Partially verified, Unverified, Failed or Verification blocked."),
    ("T-14", "Completion assessment", "Compare the outcome with the contract and set the final status.",
     "service_manager", None, ["T-13"], "always", "Final status set with reasons."),
    ("T-15", "Deliver report", "Produce the customer report (HTML, PDF and JSON).", "report_engine", None, ["T-14"],
     "always", "Report generated and stored; completion is judged on the records, not on the report."),
]


# Sign-in investigation: same plan shape, no email, URL or file tasks. Task IDs stay the same so the agent view,
# quality gate and completion assessment work unchanged.
_SIGNIN_REPLACE = {
    "T-02": ("T-02", "Analyze sign-in records", "Read the authentication log: failures, MFA prompts, countries, devices, timing.",
             "signin_analyzer", "text_extractor", ["T-01"], "sign-in log", "Sign-in analyzer run recorded, or fallback disclosed."),
    "T-03": ("T-03", "Check source addresses", "Compare source addresses with the local indicator list. No live lookup.",
             "ioc_analyzer", None, ["T-01"], "addresses present", "Indicator check run recorded."),
}
SIGNIN_TASKS = [
    _SIGNIN_REPLACE.get(t[0], t) for t in PHISHING_TASKS if t[0] not in ("T-04", "T-05")
]
SIGNIN_TASKS = [(t[0], t[1], t[2], t[3], t[4], [d for d in t[5] if d not in ("T-04", "T-05")], *t[6:]) for t in SIGNIN_TASKS]
SIGNIN_TASKS[[t[0] for t in SIGNIN_TASKS].index("T-07")] = (
    "T-07", "Evaluate hypotheses", "Score five explanations (takeover, legitimate, failed attempts, privileged account, "
    "not enough evidence) against the recorded evidence.", "reasoning_engine", None, ["T-06"], "always",
    "All five hypotheses evaluated and a reasoning version stored.")
# File triage: same plan shape. T-02 (the analysis anchor) inspects the submitted file; T-03 reads URLs found inside it;
# the email and network-log tasks (T-04, T-05) do not apply.
FILE_TASKS = [t for t in PHISHING_TASKS if t[0] not in ("T-04", "T-05")]
FILE_TASKS = [(t[0], t[1], t[2], t[3], t[4], [d for d in t[5] if d not in ("T-04", "T-05")], *t[6:]) for t in FILE_TASKS]
FILE_TASKS[[t[0] for t in FILE_TASKS].index("T-02")] = (
    "T-02", "Inspect the submitted file", "Static checks on the file's text: technique patterns, obfuscation, hash. Never run.",
    "file_analyzer", None, ["T-01"], "always", "File analyzer run recorded.")
FILE_TASKS[[t[0] for t in FILE_TASKS].index("T-03")] = (
    "T-03", "Check indicators inside the file", "Parse URLs found in the file offline (never visited) and compare with the local indicator list.",
    "url_analyzer", None, ["T-01"], "always", "URL analyzer run recorded, or not applicable.")
FILE_TASKS[[t[0] for t in FILE_TASKS].index("T-07")] = (
    "T-07", "Evaluate hypotheses", "Score five explanations (malicious, legitimate, ordinary administration, loader, not enough "
    "evidence) against the recorded evidence.", "reasoning_engine", None, ["T-06"], "always",
    "All five hypotheses evaluated and a reasoning version stored.")
PLANS = {"phishing": PHISHING_TASKS, "signin": SIGNIN_TASKS, "file_triage": FILE_TASKS}


def build(service_id: str, request: str, customer: str, evidence: list[dict], service_type: str = "phishing") -> dict:
    con = _phishing(service_id, request, customer, evidence)
    if service_type == "file_triage":
        con.update({
            "service_type": "file_triage",
            "service_name": "Suspicious File Triage & Response",
            "scope": "Static analysis of the supplied synthetic file and evidence only. The file is read as text and never run, opened "
                     "or rendered. Response actions change a simulated sandbox and never a real system.",
            "required_evidence": [
                {"item": "The suspicious script file (.ps1 .js .vbs .bat .cmd .hta .sh .py)", "required": True,
                 "supplied": any(e["source_type"] == "file" for e in evidence)},
                {"item": "Endpoint process or network records from the device that received it (.csv, .json)", "required": False,
                 "supplied": any(e["source_type"] == "log" for e in evidence)},
            ],
            "required_tasks": [{"id": t[0], "name": t[1], "required": t[6]} for t in FILE_TASKS],
            "required_deliverables": [
                "Findings with evidence references", "Five-hypothesis evaluation (malicious, legitimate, ordinary administration, "
                "loader, not enough evidence)", "Evidence gaps", "Quality review result",
                "Remediation plan with policy gate results", "Verification results for executed actions",
                "Service report (HTML, PDF, JSON)"],
        })
        return con
    if service_type != "signin":
        return con
    con.update({
        "service_type": "signin",
        "service_name": "Suspicious Sign-in Investigation & Response",
        "required_evidence": [
            {"item": "Sign-in (authentication) log (.csv or .json): timestamp, user, outcome, plus source address, "
                     "country, device and MFA result where available", "required": True,
             "supplied": any(e["source_type"] == "log" for e in evidence)},
            {"item": "Identity-provider audit log or account-owner statement", "required": False,
             "supplied": any(e["source_type"] in ("note",) for e in evidence)},
        ],
        "required_tasks": [{"id": t[0], "name": t[1], "required": t[6]} for t in SIGNIN_TASKS],
        "required_deliverables": [
            "Findings with evidence references", "Five-hypothesis evaluation (takeover, legitimate, failed attempts, "
            "privileged account, not enough evidence)", "Evidence gaps", "Quality review result",
            "Remediation plan with policy gate results", "Verification results for executed actions",
            "Service report (HTML, PDF, JSON)"],
    })
    return con


def _phishing(service_id: str, request: str, customer: str, evidence: list[dict]) -> dict:
    kinds = sorted({e["source_type"] for e in evidence})
    return {
        "service_id": service_id,
        "service_type": "phishing",
        "service_name": "Phishing Investigation & Response",
        "customer": customer,
        "customer_request": request,
        "scope": "Analysis of the supplied synthetic evidence only. Nothing is executed, visited or sent. "
                 "Response actions change a simulated sandbox and never a real system.",
        "required_evidence": [
            {"item": "Suspicious email (.eml) or a submitted URL, domain or address", "required": True,
             "supplied": any(e["source_type"] == "email" or e["filename"].startswith("submitted-indicator")
                             for e in evidence)},
            {"item": "Network or endpoint logs (.csv, .json)", "required": False,
             "supplied": any(e["source_type"] == "log" for e in evidence)},
        ],
        "evidence_supplied": kinds,
        "required_tasks": [{"id": t[0], "name": t[1], "required": t[6]} for t in PHISHING_TASKS],
        "required_deliverables": [
            "Findings with evidence references", "Five-hypothesis evaluation", "Evidence gaps",
            "Quality review result", "Remediation plan with policy gate results",
            "Verification results for executed actions", "Service report (HTML, PDF, JSON)",
        ],
        "acceptance_criteria": [
            "Every claim traces to stored evidence.",
            "Quality review verdict is Report ready.",
            "Every failure, fallback and unresolved gap is disclosed in the report.",
        ],
        "approval_requirements": "Every action needs a named approver who is not the proposer. The policy gate "
                                 "decides first and never approves.",
        "verification_requirements": "An executed action counts only when verification shows its effect.",
        "limitations": [],
        "completion_conditions": [
            "completed: every required task done, quality review passed, no disclosed limitations, every action verified.",
            "completed_with_unresolved_risks: report is possible, but gaps, limitations or unverified actions remain.",
            "partially_completed: a required task failed or ran on a fallback.",
            "failed: the evidence cannot support the service at all.",
        ],
        "completion_status": "not_started",
    }


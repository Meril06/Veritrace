"""Response action templates.

Every action is a template with a fixed meaning, a single target, a risk level and a
reversal. Nothing here talks to a real system: each action changes the incident's
sandbox state only (see sandbox.py). Free-form commands are not possible.
"""

TEMPLATES: dict[str, dict] = {
    "request_evidence": {
        "name": "Request missing evidence", "target_label": "Evidence gap (for example ED-001)",
        "target_kind": "gap", "risk": "low", "reversible": True, "sandbox_kind": "evidence_request",
        "effect": "Records a request for the missing records. Nothing is blocked or changed.",
        "rollback": "Withdraw the request.",
    },
    "notify_user": {
        "name": "Notify user", "target_label": "User", "target_kind": "user", "risk": "low",
        "reversible": True, "sandbox_kind": "user_notice",
        "effect": "Records a notice asking the user not to open the message or attachment.",
        "rollback": "Withdraw the notice.",
    },
    "block_ip": {
        "name": "Block IP address", "target_label": "IP address", "target_kind": "ip", "risk": "low",
        "reversible": True, "sandbox_kind": "blocked_ip",
        "effect": "Adds one outbound deny rule for this address in the sandbox firewall.",
        "rollback": "Remove the deny rule.",
    },
    "block_domain": {
        "name": "Block domain", "target_label": "Domain", "target_kind": "domain", "risk": "low",
        "reversible": True, "sandbox_kind": "blocked_domain",
        "effect": "Adds one name-resolution block for this domain in the sandbox resolver.",
        "rollback": "Remove the block.",
    },
    "block_url": {
        "name": "Block URL", "target_label": "URL", "target_kind": "url", "risk": "low",
        "reversible": True, "sandbox_kind": "blocked_url",
        "effect": "Adds one URL block for this exact link in the sandbox web filter.",
        "rollback": "Remove the block.",
    },
    "block_sender": {
        "name": "Block sender", "target_label": "Sender email address", "target_kind": "email_address",
        "risk": "low", "reversible": True, "sandbox_kind": "blocked_sender",
        "effect": "Adds one sender block for this address in the sandbox mail gateway.",
        "rollback": "Remove the block.",
    },
    "quarantine_file": {
        "name": "Quarantine file", "target_label": "File SHA-256", "target_kind": "file_hash",
        "risk": "medium", "reversible": True, "sandbox_kind": "quarantined_file",
        "effect": "Marks files with this hash as quarantined in the sandbox endpoint agent.",
        "rollback": "Release the file from quarantine.",
    },
    "reset_password": {
        "name": "Force password reset", "target_label": "User", "target_kind": "user", "risk": "medium",
        "reversible": True, "sandbox_kind": "password_reset",
        "effect": "Marks the account as requiring a new password at next sign-in.",
        "rollback": "Clear the reset requirement.",
    },
    "revoke_sessions": {
        "name": "Revoke active sessions", "target_label": "User", "target_kind": "user", "risk": "medium",
        "reversible": True, "sandbox_kind": "revoked_sessions",
        "effect": "Marks every active sign-in session of the account as ended in the sandbox identity provider.",
        "rollback": "Clear the revocation marker.",
    },
    "suspend_account": {
        "name": "Suspend account", "target_label": "User", "target_kind": "user", "risk": "high",
        "reversible": True, "sandbox_kind": "suspended_account",
        "effect": "Marks the account as suspended in the sandbox, so no new sign-in would be accepted.",
        "rollback": "Lift the suspension.",
    },
    "isolate_device": {
        "name": "Isolate device", "target_label": "Device", "target_kind": "device", "risk": "high",
        "reversible": True, "sandbox_kind": "isolated_device",
        "effect": "Cuts the device off from the network in the sandbox, except for management traffic.",
        "rollback": "Reconnect the device.",
    },
}


# Fixed scope text per action. What each action touches, and what it never touches.
SCOPE = {
    "evidence_request": "Records a request only. Touches no system.",
    "user_notice": "One notice record for one user in the sandbox. Sends nothing.",
    "blocked_ip": "One address in the sandbox firewall. No other rule, host or network.",
    "blocked_domain": "One domain in the sandbox resolver. Subdomains and other domains are not changed.",
    "blocked_url": "One exact URL in the sandbox web filter. Other paths on the same host are not changed.",
    "blocked_sender": "One address in the sandbox mail gateway. The rest of the sender's domain is not changed.",
    "quarantined_file": "Files with one SHA-256 in the sandbox endpoint agent. No other file is touched.",
    "password_reset": "One account flag in the sandbox. No sign-in, session or mailbox is changed.",
    "revoked_sessions": "One account's session list in the sandbox. The password and mailbox are not changed.",
    "suspended_account": "One account flag in the sandbox. Other accounts and the directory are not changed.",
    "isolated_device": "One device in the sandbox. Management traffic stays open. No other device.",
}

# What this prototype will never do, whatever the action or approval.
SAFETY = [
    "Sandbox only: every action changes simulated state, never a real system.",
    "No unrestricted shell and no arbitrary execution. Actions are fixed templates with one target.",
    "No account is suspended and no endpoint is isolated outside the sandbox.",
    "No real blocklist, firewall, resolver or mail gateway is modified.",
    "Every action needs a named approver who is not the proposer. The policy gate never approves.",
    "Every proposal, decision, execution, verification and rollback is written to the audit ledger.",
]


def public() -> list[dict]:
    return [{"id": k, **{x: v[x] for x in ("name", "target_label", "target_kind", "risk", "reversible",
                                              "effect", "rollback")}} for k, v in TEMPLATES.items()]

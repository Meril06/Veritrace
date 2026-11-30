"""One real, safe output: a short status message to the firm's own Discord or Slack channel.

Off unless VERITRACE_WEBHOOK_URL is set. The URL must be https on discord.com, discordapp.com or hooks.slack.com
(or localhost for testing). The message holds only a case id, the customer name, the new status and a short system
reason. Never evidence content, never a model's text. It is sent from a background thread with a short timeout, and a
failure never affects the case.
"""
import json
import os
import threading
import urllib.request
from urllib.parse import urlsplit

HOSTS = {"discord.com", "discordapp.com", "hooks.slack.com"}
NOTIFY = {"awaiting_approval": "needs an approval", "blocked": "needs an analyst", "awaiting_evidence": "is waiting for the customer",
          "completed": "is done", "completed_with_unresolved_risks": "is done, with open items", "partially_completed": "is partly done",
          "failed": "could not be finished"}


def url() -> str | None:
    u = (os.environ.get("VERITRACE_WEBHOOK_URL") or "").strip()
    if not u:
        return None
    p = urlsplit(u)
    if p.scheme == "https" and p.hostname in HOSTS:
        return u
    if p.scheme in ("http", "https") and p.hostname in ("localhost", "127.0.0.1"):
        return u
    return None


def message(service_id: str, customer: str, status: str, reason: str) -> str | None:
    verb = NOTIFY.get(status)
    if not verb:
        return None
    return f"VERITRACE: case {service_id} ({customer}) {verb}. {reason[:200]}".strip()


def _post(u: str, text: str) -> None:
    try:
        req = urllib.request.Request(u, data=json.dumps({"content": text, "text": text}).encode(),
                                     headers={"Content-Type": "application/json", "User-Agent": "veritrace"}, method="POST")
        urllib.request.urlopen(req, timeout=5).read()  # noqa: S310 - scheme and host checked in url()
    except Exception:  # noqa: BLE001 - a notification must never affect a case
        pass


def send(service_id: str, customer: str, status: str, reason: str, wait: bool = False) -> bool:
    u, text = url(), message(service_id, customer, status, reason)
    if not u or not text:
        return False
    t = threading.Thread(target=_post, args=(u, text), daemon=True)
    t.start()
    if wait:
        t.join(6)
    return True

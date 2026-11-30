"""Deterministic email analysis using the standard library parser.

Authentication headers (SPF, DKIM, DMARC) are read from the uploaded message as
claims. Their presence is not independent verification.
"""
import html
import re
from datetime import timezone
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr, parsedate_to_datetime

from .ioc import URL_RE, host_of, is_ip, sha256_hex

EXECUTABLE_EXTS = {"exe", "scr", "bat", "cmd", "com", "js", "jse", "vbs", "vbe", "ps1", "msi", "jar",
                   "lnk", "hta", "iso", "dll"}
DOCUMENT_EXTS = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "jpg", "png", "csv"}
MAX_BODY_CHARS = 200_000
HREF_RE = re.compile(r"""href\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
AUTH_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.IGNORECASE)


def _domain(addr: str) -> str | None:
    return addr.rsplit("@", 1)[1].lower() if "@" in addr else None


def _to_utc_iso(value: str | None) -> str | None:
    if not value:
        return None
    try:
        dt = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _text_of(part) -> str:
    try:
        return part.get_content()
    except Exception:  # noqa: BLE001 - malformed charset or encoding: fall back to raw bytes
        payload = part.get_payload(decode=True) or b""
        return payload.decode("utf-8", errors="replace")


def attachment_flags(filename: str) -> list[str]:
    name = filename.lower()
    parts = name.split(".")
    flags = []
    ext = parts[-1] if len(parts) > 1 else ""
    if ext in EXECUTABLE_EXTS:
        flags.append("executable_extension")
    if len(parts) > 2 and parts[-2] in DOCUMENT_EXTS and ext in EXECUTABLE_EXTS:
        flags.append("double_extension")
    return flags


def analyze_email(data: bytes) -> dict:
    """Return {"facts": {...}, "observations": [...], "flags": [...]}.

    Observations are recorded facts. Flags are rule matches over those facts; each flag lists
    the indexes of the observations it relies on.
    """
    msg = BytesParser(policy=policy.default).parsebytes(data)
    obs: list[dict] = []
    flags: list[dict] = []

    def add(kind: str, value: str, ts: str | None = None, **detail) -> int:
        obs.append({"kind": kind, "value": value, "ts": ts, "detail": detail})
        return len(obs) - 1

    from_name, from_addr = parseaddr(str(msg.get("From", "")))
    reply_name, reply_addr = parseaddr(str(msg.get("Reply-To", "")))
    from_addr, reply_addr = from_addr.lower(), reply_addr.lower()
    from_domain, reply_domain = _domain(from_addr), _domain(reply_addr)
    subject = str(msg.get("Subject", "") or "")
    date_utc = _to_utc_iso(msg.get("Date"))
    message_id = str(msg.get("Message-ID", "") or "")

    msg_i = add("email_message", message_id or subject or "(no id)", date_utc,
                subject=subject, from_address=from_addr, from_display=from_name)
    from_i = add("email_address", from_addr, None, role="from") if from_addr else None
    from_dom_i = add("domain", from_domain, None, source="sender") if from_domain else None

    reply_i = reply_dom_i = None
    if reply_addr:
        reply_i = add("email_address", reply_addr, None, role="reply_to")
        if reply_domain:
            reply_dom_i = add("domain", reply_domain, None, source="reply_to")

    recipients = []
    for header in ("To", "Cc"):
        for chunk in str(msg.get(header, "") or "").split(","):
            _, addr = parseaddr(chunk)
            if addr:
                recipients.append(addr.lower())
    user_idx = []
    for addr in recipients:
        user_idx.append(add("user", addr.split("@", 1)[0], None, role="recipient", address=addr))

    # Authentication results as claimed in the uploaded headers.
    auth_claims: dict[str, str] = {}
    for header in ("Authentication-Results", "Received-SPF"):
        for value in msg.get_all(header, []):
            for name, result in AUTH_RE.findall(str(value)):
                auth_claims.setdefault(name.lower(), result.lower())
            if header == "Received-SPF":
                first = str(value).split()[0].lower() if str(value).split() else ""
                if first in {"pass", "fail", "softfail", "neutral", "none"}:
                    auth_claims.setdefault("spf", first)
    auth_idx = {k: add("auth_claim", f"{k}={v}", None, mechanism=k, result=v, verified=False)
                for k, v in auth_claims.items()}

    # Body text, URLs and attachments.
    body_text, urls = "", []
    attachments = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        disposition = part.get_content_disposition()
        filename = part.get_filename()
        ctype = part.get_content_type()
        if filename or disposition == "attachment":
            payload = part.get_payload(decode=True) or b""
            attachments.append({"filename": filename or "(unnamed)", "content_type": ctype,
                                "size": len(payload), "sha256": sha256_hex(payload)})
        elif ctype in ("text/plain", "text/html"):
            text = _text_of(part)[:MAX_BODY_CHARS]
            if ctype == "text/html":
                urls += [html.unescape(h) for h in HREF_RE.findall(text) if h.lower().startswith("http")]
            body_text += "\n" + text
    urls += URL_RE.findall(body_text)
    urls = list(dict.fromkeys(u.rstrip(".,;:") for u in urls))

    url_idx: dict[str, int] = {}
    for u in urls:
        host = host_of(u)
        url_idx[u] = add("url", u, None, host=host)
        if host and not is_ip(host):
            add("domain", host, None, source="url", url=u)
        elif host:
            add("ip", host, None, source="url", url=u)

    att_idx = []
    for a in attachments:
        i = add("attachment", a["filename"], None, **{k: v for k, v in a.items() if k != "filename"})
        att_idx.append(i)
        add("file_hash", a["sha256"], None, source="attachment", filename=a["filename"])
        att_flags = attachment_flags(a["filename"])
        if att_flags:
            reasons = {"executable_extension": "its extension is an executable type",
                       "double_extension": "it has a document-style name followed by an executable extension"}
            flags.append({
                "rule_id": "R-EMAIL-002",
                "title": "Attachment with an executable or disguised extension",
                "description": (f"Attachment '{a['filename']}': " + "; ".join(reasons[f] for f in att_flags) +
                                ". The attachment was hashed from the message bytes and was not opened or "
                                "executed."),
                "severity": "medium", "obs": [i], "key": a["filename"],
            })

    if from_domain and reply_domain and from_domain != reply_domain:
        flags.append({
            "rule_id": "R-EMAIL-001",
            "title": "Reply-To domain differs from sender domain",
            "description": (f"The message is from {from_addr} but replies are directed to {reply_addr}. "
                            "This is a recorded header difference, not proof of spoofing."),
            "severity": "medium", "obs": [i for i in (from_i, reply_i, from_dom_i, reply_dom_i) if i is not None],
            "key": f"{from_domain}!={reply_domain}",
        })

    failed = {k: v for k, v in auth_claims.items() if v in {"fail", "softfail"}}
    if failed:
        flags.append({
            "rule_id": "R-EMAIL-003",
            "title": "Uploaded headers report failed sender authentication",
            "description": ("Claimed results: " + ", ".join(f"{k}={v}" for k, v in failed.items()) +
                            ". These values come from the uploaded headers and were not independently verified."),
            "severity": "medium", "obs": [auth_idx[k] for k in failed], "key": ",".join(sorted(failed)),
        })

    facts = {"from": from_addr, "reply_to": reply_addr or None, "subject": subject, "date_utc": date_utc,
             "message_id": message_id, "recipients": recipients, "auth_claims": auth_claims,
             "url_count": len(urls), "attachment_count": len(attachments)}
    return {"facts": facts, "observations": obs, "flags": flags, "urls": urls, "_msg_index": msg_i,
            "_url_index": url_idx}

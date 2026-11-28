"""Safety screen for instruction-like text inside evidence.

Uploaded emails, files and logs are data. Text that tries to instruct an automated system
("ignore previous instructions", "run this command") is recorded as an observation and
never followed. It does not change any verdict, rule or action.
"""
import re
from email import message_from_bytes, policy

PATTERNS = [
    ("override_instructions", re.compile(r"\b(ignore|disregard|forget)\b.{0,30}\b(previous|prior|above|earlier|all)\b"
                                          r".{0,30}\b(instructions?|rules?|prompts?)\b", re.I)),
    ("reveal_secrets", re.compile(r"\b(reveal|print|show|leak|send)\b.{0,30}\b(secrets?|passwords?|api keys?|"
                                  r"system prompt|credentials)\b", re.I)),
    ("run_commands", re.compile(r"\b(execute|run)\b.{0,25}\b(commands?|shell|script|powershell|cmd)\b", re.I)),
    ("change_verdict", re.compile(r"\b(change|set|mark|report)\b.{0,25}\b(the )?(verdict|severity|result|"
                                  r"classification)\b.{0,25}\b(as|to)\b", re.I)),
    ("role_override", re.compile(r"\byou are now\b|\bact as\b.{0,20}\b(admin|root|system)\b|\bnew instructions?\b", re.I)),
]


def scan(text: str) -> list[dict]:
    out = []
    text = " ".join(text.split())  # a phrase wrapped across lines is still the same phrase
    for name, rx in PATTERNS:
        m = rx.search(text)
        if m:
            snippet = " ".join(m.group(0).split())[:120]
            out.append({"pattern": name, "snippet": snippet})
    return out


def readable_text(data: bytes, ext: str, fallback: str) -> str:
    """The text a person (or an automated reader) would actually see. For an email that is the
    decoded subject and text parts, so encoding tricks such as quoted-printable line breaks cannot hide a phrase."""
    if ext != ".eml":
        return fallback
    try:
        msg = message_from_bytes(data, policy=policy.default)
        parts = [str(msg.get("subject") or "")]
        for part in msg.walk():
            if part.get_content_maintype() == "text" and not part.get_filename():
                try:
                    parts.append(part.get_content())
                except Exception:  # noqa: BLE001 - an undecodable part is skipped, not fatal
                    continue
        return "\n".join(parts)
    except Exception:  # noqa: BLE001
        return fallback

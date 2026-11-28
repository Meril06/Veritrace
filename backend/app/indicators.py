"""Submitted indicators: a URL, domain, IP address or email address typed in by the customer.

The value is validated, stored as hashed evidence like any upload, and analysed as text.
It is never fetched, resolved or connected to, so submitting an indicator cannot reach an
internal address or any other host (no server-side request is made at all).
"""
import re

from . import intake
from .analysis import ioc

BAD_SCHEMES = ("javascript:", "data:", "file:", "vbscript:", "ftp:", "gopher:", "blob:")


class IndicatorError(ValueError):
    pass


def refang(value: str) -> str:
    v = value.strip()
    v = re.sub(r"^hxxp", "http", v, flags=re.I)
    return v.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":").replace("[@]", "@")


def validate(raw: str) -> str:
    if not raw or not raw.strip():
        raise IndicatorError("Enter a URL, domain, IP address or email address.")
    if len(raw) > 2000:
        raise IndicatorError("The indicator is longer than 2000 characters.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise IndicatorError("The indicator contains control characters or line breaks. Submit one value at a time.")
    v = refang(raw)
    if v.lower().startswith(BAD_SCHEMES):
        raise IndicatorError("Only http and https links are accepted. Other schemes are refused.")
    if " " in v:
        raise IndicatorError("The indicator contains spaces. Submit one value at a time.")
    found = ioc.extract_iocs(v)
    if not any(found[k] for k in ("urls", "domains", "ips", "emails", "hashes")):
        raise IndicatorError("That does not look like a URL, domain, IP address, email address or file hash.")
    return v


def submit(conn, incident_id: str, raw: str, actor: str) -> dict:
    value = validate(raw)
    n = conn.execute("SELECT COUNT(*) AS n FROM evidence WHERE incident_id = ? AND filename LIKE 'submitted-indicator%'",
                     (incident_id,)).fetchone()["n"] + 1
    body = f"Submitted indicator (stored as text; never visited, resolved or connected to): {value}\n"
    res = intake.process_upload(conn, incident_id, f"submitted-indicator-{n}.txt", body.encode(), actor)
    res["value"] = value
    return res

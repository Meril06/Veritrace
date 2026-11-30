"""Indicator extraction and the local synthetic indicator list.

No network lookups. The indicator list is synthetic (reserved .test domains and
documentation IP ranges) so demos never point at real infrastructure.
"""
import hashlib
import re
import sqlite3
from urllib.parse import urlsplit

# A harmless marker used by demos and tests as a "known bad" file. Not malware.
SYNTHETIC_MARKER = b"VERITRACE-SYNTHETIC-MARKER-NOT-MALWARE"

IP_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
URL_RE = re.compile(r"https?://[^\s<>\"'\)\]]+", re.IGNORECASE)
SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,24})\b", re.IGNORECASE)

# Free-text domain matching only accepts these TLDs, otherwise filenames such as
# "report.csv" or "setup.exe" would be mistaken for domains.
KNOWN_TLDS = {
    "com", "net", "org", "io", "co", "info", "biz", "xyz", "top", "ru", "cn", "tk", "ml", "ga",
    "cf", "gq", "click", "online", "site", "support", "work", "zip", "mov", "us", "uk", "de",
    "in", "test", "example", "invalid",
}

SYNTHETIC_IOCS = [
    ("acme-invoices.test", "domain", "Synthetic phishing domain"),
    ("payroll-update.test", "domain", "Synthetic credential-harvesting domain"),
    ("203.0.113.9", "ip", "Synthetic command-and-control address (documentation range)"),
    ("198.51.100.23", "ip", "Synthetic staging address (documentation range)"),
    (hashlib.sha256(SYNTHETIC_MARKER).hexdigest(), "sha256", "Synthetic test file (harmless marker)"),
]


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def host_of(url: str) -> str | None:
    try:
        host = urlsplit(url).hostname
    except ValueError:
        return None
    return host.lower() if host else None


def is_ip(value: str) -> bool:
    return bool(IP_RE.fullmatch(value))


def extract_iocs(text: str) -> dict[str, set[str]]:
    """Pull indicators from free text. Domains come from URLs, email addresses and known-TLD matches."""
    urls = {u.rstrip(".,;:") for u in URL_RE.findall(text)}
    emails = {e.lower() for e in EMAIL_RE.findall(text)}
    ips = set(IP_RE.findall(text))
    hashes = {h.lower() for h in SHA256_RE.findall(text)}
    domains: set[str] = set()
    for u in urls:
        h = host_of(u)
        if h and not is_ip(h):
            domains.add(h)
    for m in DOMAIN_RE.finditer(text):
        full, tld = m.group(0).lower(), m.group(1).lower()
        if tld in KNOWN_TLDS and not is_ip(full):
            domains.add(full)
    # An email's own domain is covered by DOMAIN_RE; drop bare domains that are only email hosts
    # of the addresses found, because mailbox providers are not indicators on their own.
    email_hosts = {e.split("@", 1)[1] for e in emails}
    domains -= {d for d in email_hosts if not any(d in u for u in urls)}
    return {"urls": urls, "emails": emails, "ips": ips, "hashes": hashes, "domains": domains}


def seed_iocs(conn: sqlite3.Connection) -> None:
    if conn.execute("SELECT COUNT(*) AS n FROM ioc_list").fetchone()["n"]:
        return
    conn.executemany(
        "INSERT INTO ioc_list (indicator, type, label, source) VALUES (?, ?, ?, 'synthetic')",
        SYNTHETIC_IOCS,
    )


def lookup(conn: sqlite3.Connection, indicator: str, kind: str) -> sqlite3.Row | None:
    typ = {"domain": "domain", "ip": "ip", "file_hash": "sha256"}.get(kind)
    if not typ:
        return None
    return conn.execute(
        "SELECT * FROM ioc_list WHERE indicator = ? AND type = ?", (indicator.lower(), typ)
    ).fetchone()

"""Deterministic URL structure analysis. URLs are parsed, never fetched."""
from urllib.parse import urlsplit

from .ioc import is_ip

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly"}
RISKY_TLDS = {"zip", "mov", "top", "xyz", "click", "gq", "tk", "ml", "cf"}
KEYWORDS = ("login", "signin", "verify", "secure", "account", "update", "password", "invoice", "payment",
            "wallet")

STRONG = {
    "ip_host": "Host is a raw IP address",
    "punycode": "Host uses punycode (xn--), which can disguise lookalike characters",
    "userinfo": "URL contains '@' user information before the host",
    "shortener": "Host is a known URL shortener",
    "risky_tld": "Top-level domain is on the local risky list",
}
WEAK = {
    "non_https": "URL uses plain http",
    "odd_port": "URL uses a non-standard port",
    "many_subdomains": "Host has many subdomain levels",
    "long_url": "URL is unusually long",
    "keyword": "URL contains a credential or payment keyword",
}


def analyze_url(url: str) -> dict:
    """Return structure plus the strong and weak flags that matched."""
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        port = parts.port
    except ValueError:
        return {"url": url, "host": None, "scheme": None, "port": None, "path": "",
                "strong": [], "weak": [], "parse_error": True}

    strong, weak = [], []
    if host and is_ip(host):
        strong.append("ip_host")
    if "xn--" in host:
        strong.append("punycode")
    if "@" in parts.netloc:
        strong.append("userinfo")
    if host in SHORTENERS:
        strong.append("shortener")
    if host.rsplit(".", 1)[-1] in RISKY_TLDS:
        strong.append("risky_tld")

    if parts.scheme == "http":
        weak.append("non_https")
    if port is not None and port not in (80, 443):
        weak.append("odd_port")
    if host and not is_ip(host) and host.count(".") >= 4:
        weak.append("many_subdomains")
    if len(url) > 120:
        weak.append("long_url")
    lowered = (host + parts.path + (parts.query or "")).lower()
    if any(k in lowered for k in KEYWORDS):
        weak.append("keyword")

    return {"url": url, "host": host or None, "scheme": parts.scheme, "port": port, "path": parts.path,
            "strong": strong, "weak": weak, "parse_error": False}


def describe_flags(result: dict) -> list[str]:
    return [STRONG[f] for f in result["strong"]] + [WEAK[f] for f in result["weak"]]


def url_severity(result: dict) -> str | None:
    """Tiering used for findings: one weak signal alone stays informational."""
    if result["strong"]:
        return "medium"
    if len(result["weak"]) >= 2:
        return "low"
    if len(result["weak"]) == 1:
        return "info"
    return None

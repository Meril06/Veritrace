"""Checks applied to every model-written text before a person sees it.

A draft is rejected (and the rule-based text shown instead) when it cites a record ID that is not in the facts the
model was given, or says something is confirmed. Rejections are recorded in the incident's audit chain by the caller.
"""
import json
import re

ID_RE = re.compile(r"\b[A-Z]{1,4}-\d{2,4}\b")


def known_ids(facts) -> set[str]:
    return set(ID_RE.findall(json.dumps(facts)))


def check(text: str, facts) -> str | None:
    """Return the reason to reject the text, or None if it passes."""
    if not text or not text.strip():
        return "the model returned nothing"
    stray = sorted(set(ID_RE.findall(text)) - known_ids(facts))
    if stray:
        return f"the draft cited IDs that are not in the records: {', '.join(stray)}"
    if re.search(r"\bconfirmed\b", text, re.I) and not re.search(r"\b(not|never|un)\W*confirmed", text, re.I):
        return "the draft claimed something was confirmed"
    return None


def parse_json(text: str):
    """Pull the first JSON value out of a reply, or None."""
    m = re.search(r"[\[{].*[\]}]", text, re.S)
    if not m:
        return None
    try:
        return json.loads(m.group(0))
    except ValueError:
        return None

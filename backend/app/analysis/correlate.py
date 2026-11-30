"""Rule-based correlation between observations from different evidence items.

Three link types, each created only when a rule supports it:

  direct      the same indicator (domain, ip, url, file hash, email address) appears in two
              evidence items. Classified observed: the identifier really is in both records.
  contextual  the same user or device identifier appears in two evidence items. Classified
              inferred: matching identifiers suggest, but do not prove, the same activity.
  temporal    two events from different evidence items are within the time window AND those
              evidence items are already linked by a direct or contextual rule. Classified
              inferred. Timing alone never creates a link.

Nothing here uses a language model.
"""
from datetime import datetime, timezone
from itertools import combinations

INDICATOR_KINDS = {"domain", "ip", "url", "file_hash", "email_address"}
CONTEXT_KINDS = {"user", "device"}
EVENT_KINDS = {"email_message", "network_connection", "dns_query", "endpoint_event", "signin"}
DEFAULT_WINDOW_SECONDS = 600

KIND_LABEL = {"domain": "Domain", "ip": "IP address", "url": "URL", "file_hash": "File hash",
              "email_address": "Email address", "user": "User", "device": "Device"}


def _epoch(ts: str) -> float:
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()


def _key(o: dict) -> tuple[str, str]:
    return o["kind"], (o["value"] if o["kind"] == "url" else o["value"].lower())


def correlate(observations: list[dict], window_seconds: int = DEFAULT_WINDOW_SECONDS) -> list[dict]:
    links: list[dict] = []
    groups: dict[tuple[str, str], dict[str, dict]] = {}
    for o in sorted(observations, key=lambda o: (o["ts"] or "9999", o["id"])):
        if o["kind"] in INDICATOR_KINDS | CONTEXT_KINDS:
            groups.setdefault(_key(o), {}).setdefault(o["evidence_id"], o)

    parent: dict[str, str] = {}

    def find(x: str) -> str:
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for (kind, value), by_ev in sorted(groups.items()):
        if len(by_ev) < 2:
            continue
        for ea, eb in combinations(sorted(by_ev), 2):
            a, b = by_ev[ea], by_ev[eb]
            direct = kind in INDICATOR_KINDS
            label = KIND_LABEL[kind]
            links.append({
                "link_type": "direct" if direct else "contextual",
                "classification": "observed" if direct else "inferred",
                "rule_id": "COR-DIRECT-001" if direct else "COR-CTX-001",
                "link_key": f"{kind}:{value}",
                "obs_a": a["id"], "obs_b": b["id"], "evidence_a": ea, "evidence_b": eb,
                "explanation": (f"{label} '{value}' appears in both {ea} and {eb}." if direct else
                                f"{label} '{value}' appears in both {ea} and {eb}. That the two records "
                                "describe the same activity is an inference."),
            })
            parent[find(ea)] = find(eb)

    events = sorted((o for o in observations if o["kind"] in EVENT_KINDS and o["ts"]),
                    key=lambda o: _epoch(o["ts"]))
    best: dict[tuple[str, str], tuple[float, dict, dict]] = {}
    for i, a in enumerate(events):
        ta = _epoch(a["ts"])
        for b in events[i + 1:]:
            gap = _epoch(b["ts"]) - ta
            if gap > window_seconds:
                break
            if a["evidence_id"] == b["evidence_id"]:
                continue
            if find(a["evidence_id"]) != find(b["evidence_id"]) or a["evidence_id"] not in parent \
                    or b["evidence_id"] not in parent:
                continue
            pair = tuple(sorted((a["evidence_id"], b["evidence_id"])))
            if pair not in best or gap < best[pair][0]:
                best[pair] = (gap, a, b)

    for (ea, eb), (gap, a, b) in sorted(best.items()):
        first, second = (a, b) if a["evidence_id"] == ea else (b, a)
        links.append({
            "link_type": "temporal", "classification": "inferred", "rule_id": "COR-TEMP-001",
            "link_key": f"within {int(gap)}s",
            "obs_a": first["id"], "obs_b": second["id"], "evidence_a": ea, "evidence_b": eb,
            "explanation": (f"{first['kind'].replace('_', ' ')} '{first['value']}' ({ea}) and "
                            f"{second['kind'].replace('_', ' ')} '{second['value']}' ({eb}) are {int(gap)} "
                            "seconds apart, and these evidence items are already linked by a shared "
                            "indicator or identity. Timing alone does not show causation."),
        })
    return links

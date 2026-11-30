"""Network and endpoint log analysis for CSV or JSON records.

Parsing is plain csv/json. Rows that cannot be read are counted and skipped, never guessed.
"""
import csv
import io
import json
from collections import Counter
from datetime import datetime, timezone

from .ioc import is_ip

MAX_ROWS = 50_000
MAX_EVENT_OBS = 500

ALIASES = {
    "ts": ("timestamp", "time", "ts", "@timestamp", "datetime"),
    "src_ip": ("src_ip", "source_ip", "src", "source"),
    "dst_ip": ("dst_ip", "dest_ip", "destination_ip", "dst", "destination"),
    "dst_port": ("dst_port", "dest_port", "destination_port", "port"),
    "protocol": ("protocol", "proto"),
    "dns_query": ("dns_query", "query", "qname", "domain"),
    "outcome": ("outcome", "action", "status", "result"),
    "device": ("device", "device_id", "host", "endpoint"),
    "user": ("user", "username", "account"),
    "event": ("event", "event_type", "activity"),
    "process": ("process", "process_name", "image"),
    "parent": ("parent", "parent_process", "parent_image"),
}
COMMON_PORTS = {20, 21, 22, 25, 53, 80, 110, 123, 143, 443, 465, 587, 993, 995}
MAIL_CLIENTS = {"outlook.exe", "thunderbird.exe", "mail_client.exe", "winmail.exe"}
SAFE_CHILDREN = {"outlook.exe", "thunderbird.exe", "mail_client.exe", "winmail.exe", "chrome.exe",
                 "msedge.exe", "firefox.exe", "acrord32.exe", "winword.exe", "excel.exe"}
REPEAT_THRESHOLD = 5


def parse_ts(value) -> str | None:
    """Normalise a timestamp to UTC ISO-8601 (second precision), or None if unreadable."""
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            return datetime.fromtimestamp(float(value), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        except (OverflowError, OSError, ValueError):
            return None
    s = str(value).strip()
    if " " in s and "T" not in s:
        s = s.replace(" ", "T", 1)
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _normalise(row: dict) -> dict:
    lowered = {str(k).strip().lower(): v for k, v in row.items() if k is not None}
    out = {}
    for canon, names in ALIASES.items():
        for n in names:
            if n in lowered and lowered[n] not in (None, ""):
                out[canon] = lowered[n]
                break
    return out


def load_rows(text: str, ext: str) -> tuple[list[dict], int]:
    """Return (rows, unreadable_count)."""
    if ext == ".json":
        data = json.loads(text)
        if isinstance(data, dict):
            for key in ("events", "records", "logs", "data"):
                if isinstance(data.get(key), list):
                    data = data[key]
                    break
            else:
                data = [data]
        rows = [r for r in data if isinstance(r, dict)] if isinstance(data, list) else []
        return rows[:MAX_ROWS], (len(data) - len(rows)) if isinstance(data, list) else 1
    reader = csv.DictReader(io.StringIO(text))
    rows, bad = [], 0
    for r in reader:
        if len(rows) >= MAX_ROWS:
            break
        if None in r:  # more fields than headers: malformed
            bad += 1
            continue
        rows.append(r)
    return rows, bad


def looks_like_log(rows: list[dict]) -> bool:
    if not rows:
        return False
    norm = _normalise(rows[0])
    has_time = "ts" in norm
    has_signal = any(k in norm for k in ("dst_ip", "dns_query", "event", "process", "device", "user"))
    return has_time and has_signal


def analyze_log(text: str, ext: str) -> dict:
    rows, unreadable = load_rows(text, ext)
    obs: list[dict] = []
    flags: list[dict] = []
    seen: dict[tuple[str, str], int] = {}
    event_obs = 0
    truncated = False
    dst_counts: Counter = Counter()
    dst_first: dict[str, int] = {}
    port_events: dict[int, list[int]] = {}
    skipped_ts = 0

    def add(kind: str, value: str, ts: str | None = None, **detail) -> int:
        obs.append({"kind": kind, "value": value, "ts": ts, "detail": detail})
        return len(obs) - 1

    def add_once(kind: str, value: str, ts: str | None = None, **detail) -> int:
        key = (kind, value)
        if key not in seen:
            seen[key] = add(kind, value, ts, **detail)
        return seen[key]

    for n, raw in enumerate(rows, start=1):
        r = _normalise(raw)
        ts = parse_ts(r.get("ts"))
        if ts is None:
            skipped_ts += 1
        dev, usr = r.get("device"), r.get("user")
        dev_i = add_once("device", str(dev).lower(), ts, source="log") if dev else None
        usr_i = add_once("user", str(usr).split("@", 1)[0].lower(), ts, source="log") if usr else None
        row_refs = [i for i in (dev_i, usr_i) if i is not None]

        dst, query = r.get("dst_ip"), r.get("dns_query")
        port = None
        if r.get("dst_port") is not None:
            try:
                port = int(float(r["dst_port"]))
            except (TypeError, ValueError):
                port = None

        if dst:
            dst = str(dst).strip()
            add_once("ip", dst, ts, role="destination", source="log")
            if event_obs < MAX_EVENT_OBS:
                value = f"{r.get('src_ip', '?')} -> {dst}" + (f":{port}" if port is not None else "")
                ci = add("network_connection", value, ts, row=n, src_ip=r.get("src_ip"), dst_ip=dst,
                         dst_port=port, protocol=r.get("protocol"), outcome=str(r.get("outcome", "")).lower(),
                         dns_query=query, device=dev, user=usr)
                event_obs += 1
                dst_counts[dst] += 1
                dst_first.setdefault(dst, ci)
                if port is not None and port not in COMMON_PORTS:
                    port_events.setdefault(port, []).append(ci)
            else:
                truncated = True
        if query:
            q = str(query).strip().lower().rstrip(".")
            if not is_ip(q):
                add_once("domain", q, ts, source="dns", row=n)
                if event_obs < MAX_EVENT_OBS:
                    add("dns_query", q, ts, row=n, device=dev, outcome=str(r.get("outcome", "")).lower())
                    event_obs += 1
                else:
                    truncated = True

        if r.get("event") or r.get("process"):
            process = str(r.get("process", "")).lower()
            parent = str(r.get("parent", "")).lower()
            if event_obs < MAX_EVENT_OBS:
                ei = add("endpoint_event", f"{r.get('event', 'event')}: {process or '(no process)'}", ts,
                         row=n, process=process, parent=parent, device=dev, user=usr)
                event_obs += 1
                if parent in MAIL_CLIENTS and process and process not in SAFE_CHILDREN:
                    flags.append({
                        "rule_id": "R-END-001",
                        "title": "Process started by a mail client",
                        "description": (f"Record {n} shows '{process}' started by '{parent}'. This is a recorded "
                                        "event; it does not by itself show the process was malicious."),
                        "severity": "medium", "obs": [ei] + row_refs, "key": f"{parent}>{process}",
                    })
            else:
                truncated = True

    for dst, count in dst_counts.items():
        if count >= REPEAT_THRESHOLD:
            flags.append({
                "rule_id": "R-NET-003",
                "title": "Repeated connections to one destination",
                "description": f"{count} connections to {dst} are recorded. Only the count is reported; "
                               "no interpretation of timing or intent is made.",
                "severity": "low", "obs": [dst_first[dst]], "key": dst,
            })
    for port, idxs in port_events.items():
        flags.append({
            "rule_id": "R-NET-002",
            "title": "Connection to an uncommon destination port",
            "description": f"{len(idxs)} connection(s) to port {port}, which is not on the common-port list.",
            "severity": "low", "obs": idxs[:3], "key": str(port),
        })

    facts = {"rows": len(rows), "unreadable_rows": unreadable, "rows_without_timestamp": skipped_ts,
             "events_recorded": event_obs, "truncated": truncated}
    return {"facts": facts, "observations": obs, "flags": flags}

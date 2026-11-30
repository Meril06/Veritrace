"""Sign-in (authentication) log analysis for CSV or JSON records.

Fixed rules only. A rule reports what the records show (a count, two times, two countries); it never says a person
or an account is compromised. Timestamps are read as UTC. Rows that cannot be read are counted and skipped.

Expected columns (names are matched case-insensitively): timestamp, user, src_ip, country, device, outcome
(success or failure), mfa (passed, failed, denied, not_required), app.
"""
from collections import Counter, defaultdict
from datetime import datetime, timezone

from .log_analyzer import load_rows, parse_ts
from .ioc import is_ip

ALIASES = {
    "ts": ("timestamp", "time", "ts", "@timestamp", "datetime"),
    "user": ("user", "username", "account", "principal"),
    "src_ip": ("src_ip", "source_ip", "ip", "client_ip", "ip_address"),
    "country": ("country", "geo_country", "country_code"),
    "device": ("device", "device_id", "host", "user_agent"),
    "outcome": ("outcome", "result", "status", "action"),
    "mfa": ("mfa", "mfa_result", "second_factor"),
    "app": ("app", "application", "resource", "service"),
}
OK = {"success", "succeeded", "ok", "allowed", "passed"}
FAIL = {"failure", "failed", "fail", "denied", "invalid_password", "error"}
MFA_BAD = {"denied", "failed", "fail", "no_response", "timeout", "rejected"}
PRIVILEGED = ("admin", "svc-", "root")

TRAVEL_HOURS = 2          # successes in two countries closer than this are flagged
BURST_FAILS = 5           # failures before a success
BURST_MINUTES = 15
MFA_PROMPTS = 3
MFA_MINUTES = 10
SPRAY_USERS = 5
MAX_ROWS = 50_000
MAX_EVENT_OBS = 500


def _norm(row: dict) -> dict:
    low = {str(k).strip().lower(): v for k, v in row.items() if k is not None}
    out = {}
    for canon, names in ALIASES.items():
        for n in names:
            if n in low and low[n] not in (None, ""):
                out[canon] = str(low[n]).strip()
                break
    return out


def looks_like_signin(rows: list[dict]) -> bool:
    """A sign-in log has a time, a user and an outcome or MFA field, and no destination address."""
    if not rows:
        return False
    sample = [_norm(r) for r in rows[:20]]
    low = {str(k).strip().lower() for k in rows[0]}
    if low & {"dst_ip", "dest_ip", "destination_ip", "dns_query", "process", "parent"}:
        return False
    return any("ts" in n and "user" in n and ("outcome" in n or "mfa" in n or "country" in n) for n in sample)


def _epoch(ts: str) -> float:
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()


def analyze_signin(text: str, ext: str) -> dict:
    raw_rows, unreadable = load_rows(text, ext)
    obs: list[dict] = []
    flags: list[dict] = []
    seen: dict[tuple[str, str], int] = {}
    events: list[dict] = []
    skipped = 0
    truncated = False

    def add(kind, value, ts=None, **detail) -> int:
        obs.append({"kind": kind, "value": value, "ts": ts, "detail": detail})
        return len(obs) - 1

    def once(kind, value, ts=None, **detail) -> int:
        key = (kind, value)
        if key not in seen:
            seen[key] = add(kind, value, ts, **detail)
        return seen[key]

    for n, raw in enumerate(raw_rows[:MAX_ROWS], start=1):
        r = _norm(raw)
        ts = parse_ts(r.get("ts"))
        user = (r.get("user") or "").split("@", 1)[0].lower()
        if not ts or not user:
            skipped += 1
            continue
        outcome = (r.get("outcome") or "").lower()
        ok = outcome in OK
        bad = outcome in FAIL
        ip = r.get("src_ip", "")
        ip = ip if is_ip(ip) else ""
        country = (r.get("country") or "").upper()
        mfa = (r.get("mfa") or "").lower()
        refs = [once("user", user, ts, source="signin")]
        if ip:
            refs.append(once("ip", ip, ts, role="source", source="signin"))
        if r.get("device"):
            refs.append(once("device", r["device"].lower(), ts, source="signin"))
        if country:
            once("country", country, ts, source="signin")
        if len(events) < MAX_EVENT_OBS:
            i = add("signin", f"{user} {'succeeded' if ok else 'failed' if bad else outcome or 'unknown'}"
                              + (f" from {ip}" if ip else "") + (f" ({country})" if country else ""), ts,
                    row=n, user=user, src_ip=ip, country=country, device=(r.get("device") or "").lower(),
                    outcome="success" if ok else "failure" if bad else outcome, mfa=mfa, app=r.get("app", ""))
            events.append({"i": i, "t": _epoch(ts), "ts": ts, "user": user, "ip": ip, "country": country,
                           "dev": (r.get("device") or "").lower(), "ok": ok, "bad": bad, "mfa": mfa, "row": n,
                           "refs": refs})
        else:
            truncated = True
    events.sort(key=lambda e: e["t"])
    by_user: dict[str, list[dict]] = defaultdict(list)
    for e in events:
        by_user[e["user"]].append(e)

    for user, ev in sorted(by_user.items()):
        priv = user.startswith(PRIVILEGED)
        # R-AUTH-001 impossible travel: successes in two countries closer in time than a plausible journey
        last_ok = None
        for e in ev:
            if not e["ok"] or not e["country"]:
                continue
            if last_ok and e["country"] != last_ok["country"] and (e["t"] - last_ok["t"]) < TRAVEL_HOURS * 3600:
                mins = int((e["t"] - last_ok["t"]) / 60)
                flags.append({"rule_id": "R-AUTH-001", "title": "Sign-ins from two countries too close in time",
                              "description": f"{user} signed in from {last_ok['country']} (record {last_ok['row']}) and "
                                             f"{e['country']} (record {e['row']}) {mins} minutes apart. Travel that fast is "
                                             "not plausible, but a VPN or proxy could explain it. The records cannot show which.",
                              "severity": "high" if priv else "medium", "obs": [last_ok["i"], e["i"]],
                              "key": f"{user}:{last_ok['country']}>{e['country']}"})
            last_ok = e
        # R-AUTH-002 many failures, then a success
        for k, e in enumerate(ev):
            if not e["ok"]:
                continue
            window = [x for x in ev[:k] if x["bad"] and e["t"] - x["t"] <= BURST_MINUTES * 60]
            if len(window) >= BURST_FAILS:
                flags.append({"rule_id": "R-AUTH-002", "title": "Repeated failed sign-ins followed by a success",
                              "description": f"{user} had {len(window)} failed sign-ins in {BURST_MINUTES} minutes, then a "
                                             f"success at {e['ts']} (record {e['row']}). The pattern fits guessing; it does "
                                             "not show who the success belongs to.",
                              "severity": "high", "obs": [w["i"] for w in window[:3]] + [e["i"]],
                              "key": f"{user}:{e['ts']}"})
                break
        else:
            fails = [x for x in ev if x["bad"]]
            if len(fails) >= BURST_FAILS:
                flags.append({"rule_id": "R-AUTH-005", "title": "Repeated failed sign-ins, no success",
                              "description": f"{user} had {len(fails)} failed sign-ins and no success in these records.",
                              "severity": "low", "obs": [f["i"] for f in fails[:3]], "key": f"{user}:fails"})
        # R-AUTH-003 MFA prompts that were refused or ignored, then a success
        for k, e in enumerate(ev):
            if not e["ok"]:
                continue
            prompts = [x for x in ev[:k] if x["mfa"] in MFA_BAD and e["t"] - x["t"] <= MFA_MINUTES * 60]
            if len(prompts) >= MFA_PROMPTS:
                flags.append({"rule_id": "R-AUTH-003", "title": "Repeated refused MFA prompts, then approval",
                              "description": f"{user} had {len(prompts)} refused or unanswered MFA prompts in {MFA_MINUTES} "
                                             f"minutes, then a success at {e['ts']} (record {e['row']}). This fits MFA "
                                             "prompt fatigue; the records do not show who pressed approve.",
                              "severity": "high", "obs": [p["i"] for p in prompts[:3]] + [e["i"]],
                              "key": f"{user}:{e['ts']}"})
                break
        # R-AUTH-004 first success from a country and device not seen before for this user
        ok_ev = [x for x in ev if x["ok"]]
        for k, e in enumerate(ok_ev):
            before = ok_ev[:k]
            if len(before) >= 3 and e["country"] and e["dev"] and e["country"] not in {b["country"] for b in before} \
                    and e["dev"] not in {b["dev"] for b in before}:
                flags.append({"rule_id": "R-AUTH-004", "title": "Success from a new country and a new device",
                              "description": f"{user} had {len(before)} earlier successes in these records, none from "
                                             f"{e['country']} or device '{e['dev']}'. The history is only what this file "
                                             "contains, so 'new' means new to these records.",
                              "severity": "high" if priv else "medium", "obs": [e["i"]], "key": f"{user}:{e['country']}:{e['dev']}"})
                break

    # R-AUTH-006 one source address failing against many accounts (password spraying)
    targets: dict[str, set[str]] = defaultdict(set)
    first_idx: dict[str, int] = {}
    for e in events:
        if e["bad"] and e["ip"]:
            targets[e["ip"]].add(e["user"])
            first_idx.setdefault(e["ip"], e["i"])
    for ip, users in sorted(targets.items()):
        if len(users) >= SPRAY_USERS:
            hit = [e for e in events if e["ip"] == ip and e["ok"]]
            flags.append({"rule_id": "R-AUTH-006", "title": "One address failed against many accounts",
                          "description": f"{ip} failed to sign in as {len(users)} different accounts"
                                         + (f" and succeeded as {', '.join(sorted({h['user'] for h in hit}))}" if hit else "")
                                         + ". This fits password spraying.",
                          "severity": "high" if hit else "medium", "obs": [first_idx[ip]] + [h["i"] for h in hit[:2]], "key": ip})

    # R-AUTH-007 sign-in outside 06:00 to 22:00 UTC for an account whose other sign-ins are inside it
    for user, ev in sorted(by_user.items()):
        oks = [e for e in ev if e["ok"]]
        hours = [int(e["ts"][11:13]) for e in oks]
        if len(oks) >= 4:
            usual = Counter(6 <= h < 22 for h in hours)
            odd = [e for e, h in zip(oks, hours) if not 6 <= h < 22]
            if usual[True] >= 3 and 0 < len(odd) <= 2:
                flags.append({"rule_id": "R-AUTH-007", "title": "Success at an unusual hour",
                              "description": f"{user} succeeded at {odd[0]['ts']} (UTC), outside the 06:00 to 22:00 hours "
                                             "of their other sign-ins. Time zones can explain this.",
                              "severity": "low", "obs": [odd[0]["i"]], "key": f"{user}:{odd[0]['ts']}"})
    facts = {"rows": len(raw_rows), "unreadable_rows": unreadable, "rows_without_timestamp_or_user": skipped,
             "signins_recorded": len(events), "users": len(by_user), "truncated": truncated}
    return {"facts": facts, "observations": obs, "flags": flags}

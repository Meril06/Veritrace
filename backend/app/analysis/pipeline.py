"""Run the deterministic analysis for one incident and persist observations, findings and correlations.

Re-running is idempotent: derived rows for the incident are replaced, evidence is untouched.
Stored evidence is re-hashed before use. A file that no longer matches its recorded hash is not
analysed and produces an integrity finding instead.
"""
import json
import sqlite3
from pathlib import Path

from .. import audit
from ..db import now_iso
from .. import intake as intake_mod
from ..intake import decode_text, sha256_hex
from . import email_analyzer, file_analyzer, ioc, log_analyzer, safety, signin_analyzer, url_analyzer
from .records import VERSIONS, AnalysisRunRecord
from .correlate import correlate

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3}
# The same indicator or identity is recorded once per evidence item, however often it appears.
DEDUPED_KINDS = {"url", "domain", "ip", "file_hash", "email_address", "user", "device"}


class _AnalyzerFailed(Exception):
    def __init__(self, name: str, cause: Exception | None):
        super().__init__(name)
        self.name, self.cause = name, cause


class _Store:
    """Allocates IDs and collects rows for one run."""

    def __init__(self, incident_id: str, fail_analyzers: frozenset = frozenset()):
        self.incident_id = incident_id
        self.fail_analyzers = fail_analyzers  # demo and test hook: make these analyzers raise
        self.observations: list[dict] = []
        self.findings: list[dict] = []
        self._seen_findings: set[tuple] = set()
        self.runs: list[dict] = []
        self.safety_hits: list[dict] = []

    def add_run(self, evidence_id: str, analyzer: str, status: str, observations: int = 0, indicators=(),
                findings=(), warnings=(), errors=()) -> None:
        """Validate and keep one analyzer execution record."""
        rec = AnalysisRunRecord(
            analysis_id=f"AN-{len(self.runs) + 1:03d}", evidence_id=evidence_id, analyzer=analyzer,
            analyzer_version=VERSIONS[analyzer], status=status, observations=observations,
            indicators=sorted(set(indicators)), findings=sorted(set(findings)), warnings=list(warnings),
            errors=list(errors), timestamp=now_iso())
        self.runs.append(rec.model_dump())

    def add_observations(self, evidence_id: str, items: list[dict]) -> list[str]:
        ids = []
        for it in items:
            oid = f"OB-{len(self.observations) + 1:03d}"
            self.observations.append({"id": oid, "evidence_id": evidence_id, "kind": it["kind"],
                                      "value": it["value"], "ts": it.get("ts"),
                                      "detail": it.get("detail", {})})
            ids.append(oid)
        return ids

    def add_finding(self, rule_id: str, title: str, description: str, severity: str,
                    evidence_ids: list[str], observation_ids: list[str], key: str,
                    classification: str = "observed") -> None:
        sig = (rule_id, tuple(sorted(evidence_ids)), key)
        if sig in self._seen_findings:
            return
        self._seen_findings.add(sig)
        self.findings.append({
            "id": f"FD-{len(self.findings) + 1:03d}", "rule_id": rule_id, "title": title,
            "description": description, "severity": severity, "classification": classification,
            "evidence_ids": sorted(evidence_ids), "observation_ids": observation_ids,
        })


def _obs_from_iocs(found: dict[str, set[str]], source: str) -> list[dict]:
    out: list[dict] = []
    for u in sorted(found["urls"]):
        host = ioc.host_of(u)
        out.append({"kind": "url", "value": u, "detail": {"host": host, "source": source}})
        if host:
            out.append({"kind": "ip" if ioc.is_ip(host) else "domain", "value": host,
                        "detail": {"source": "url", "url": u}})
    url_hosts = {ioc.host_of(u) for u in found["urls"]}
    for d in sorted(found["domains"] - url_hosts):
        out.append({"kind": "domain", "value": d, "detail": {"source": source}})
    for ip in sorted(found["ips"] - url_hosts):
        out.append({"kind": "ip", "value": ip, "detail": {"source": source}})
    for h in sorted(found["hashes"]):
        out.append({"kind": "file_hash", "value": h, "detail": {"source": source}})
    for e in sorted(found["emails"]):
        out.append({"kind": "email_address", "value": e, "detail": {"role": "mentioned", "source": source}})
    return out


def _analyze_evidence(conn: sqlite3.Connection, store: _Store, ev: sqlite3.Row) -> str:
    """Analyse one evidence item. Returns 'analyzed' or 'failed'."""
    eid = ev["id"]
    path = Path(ev["stored_path"])
    integ = intake_mod.record_integrity(conn, store.incident_id, ev)
    if not path.exists():
        store.add_finding("R-INT-001", "Stored evidence file is missing",
                          f"{eid} ({ev['filename']}) could not be read, so it was not analysed.",
                          "high", [eid], [], "missing")
        return "failed"
    data = path.read_bytes()
    if sha256_hex(data) != ev["sha256"]:
        store.add_finding(
            "R-INT-001", "Stored evidence no longer matches its recorded hash",
            f"{eid} ({ev['filename']}) has a different SHA-256 from the one recorded at intake. It was "
            "not analysed and conclusions must not rely on it.", "high", [eid], [], "mismatch")
        return "failed"

    ext = Path(ev["filename"]).suffix.lower()
    text = decode_text(data)
    parts: list[dict] = []
    notes: dict = {}
    findings_before = {f["id"] for f in store.findings}

    def execute(name: str, fn):
        """Run one analyzer. One retry, then report the failure to the caller."""
        last = None
        for attempt in (1, 2):
            try:
                if name in store.fail_analyzers:
                    raise RuntimeError("simulated analyzer failure")
                return fn(), attempt
            except Exception as exc:  # noqa: BLE001 - an analyzer failure must never stop the run
                last = exc
        raise _AnalyzerFailed(name, last)

    primary: tuple[str, object] | None = None
    is_log = False
    if ext == ".eml":
        primary = ("email_analyzer", lambda: email_analyzer.analyze_email(data))
    elif ext in (".csv", ".json"):
        try:
            rows, _ = log_analyzer.load_rows(text, ext)
            is_log = log_analyzer.looks_like_log(rows)
        except ValueError:
            is_log = False
        if is_log and signin_analyzer.looks_like_signin(rows):
            primary = ("signin_analyzer", lambda: signin_analyzer.analyze_signin(text, ext))
        elif is_log:
            primary = ("log_analyzer", lambda: log_analyzer.analyze_log(text, ext))

    status = "analyzed"
    if primary:
        name, fn = primary
        try:
            res, attempt = execute(name, fn)
            parts.append(res)
            notes["email" if name == "email_analyzer" else "signin" if name == "signin_analyzer" else "log"] = res["facts"]
            store.add_run(eid, name, "completed", len(res["observations"]),
                          [o["value"] for o in res["observations"] if o["kind"] in ("domain", "ip", "file_hash", "url")],
                          [], ["Succeeded on the second attempt."] if attempt == 2 else [])
        except _AnalyzerFailed as fail:
            err = f"{type(fail.cause).__name__}: {fail.cause}"[:200]
            found = ioc.extract_iocs(text)
            fallback = {"observations": _obs_from_iocs(found, "text"), "flags": [], "facts": {}}
            parts.append(fallback)
            store.add_run(eid, name, "failed", 0, errors=[err, "Retried once; the retry also failed."])
            store.add_run(eid, "text_extractor", "completed_with_fallback", len(fallback["observations"]),
                          [o["value"] for o in fallback["observations"] if o["kind"] in ("domain", "ip", "file_hash", "url")],
                          warnings=[f"Used in place of {name}. Header and field-level checks did not run."])
            store.add_finding("R-ANL-001", "A specialist analyzer failed; a basic parser was used",
                              f"{eid} ({ev['filename']}): {name} failed twice ({type(fail.cause).__name__}). Only "
                              "URLs, domains, addresses and hashes found in the raw text were extracted. Checks that "
                              "need parsed fields did not run, so absent findings here are not evidence of safety.",
                              "low", [eid], [], "fallback")
    else:
        found = ioc.extract_iocs(text)
        obs = _obs_from_iocs(found, "text")
        parts.append({"observations": obs, "flags": [], "facts": {}})
        store.add_run(eid, "text_extractor", "completed", len(obs),
                      [o["value"] for o in obs if o["kind"] in ("domain", "ip", "file_hash", "url")])

    try:
        fres, attempt = execute("file_analyzer", lambda: file_analyzer.analyze_file(ev["filename"], ext, data, text))
        parts.append(fres)
        notes["file"] = fres["facts"]
        store.add_run(eid, "file_analyzer", "completed", len(fres["observations"]), [],
                      [], ["Succeeded on the second attempt."] if attempt == 2 else [])
    except _AnalyzerFailed as fail:
        store.add_run(eid, "file_analyzer", "failed", 0,
                      errors=[f"{type(fail.cause).__name__}: {fail.cause}"[:200], "Retried once; the retry also failed."])
        store.add_finding("R-ANL-001", "Static file checks did not run",
                          f"{eid} ({ev['filename']}): file_analyzer failed twice. Static file checks are missing for "
                          "this item.", "low", [eid], [], "file-failed")

    hits = safety.scan(safety.readable_text(data, ext, text))
    if hits:
        notes["safety"] = hits
        obs_i = [{"kind": "instruction_like_text", "value": h["snippet"],
                  "detail": {"pattern": h["pattern"], "handling": "Untrusted evidence content. Recorded, never "
                             "followed, and it changes no verdict, rule or action."}} for h in hits]
        parts.append({"observations": obs_i, "flags": [
            {"rule_id": "R-SAFE-001", "title": "Evidence contains instruction-like text",
             "description": f"The content of {ev['filename']} contains text that addresses an automated system "
                            f"({', '.join(h['pattern'].replace('_', ' ') for h in hits)}). It was treated as data. "
                            "It was not followed and did not influence any result.",
             "severity": "low", "key": "instruction-like", "obs": list(range(len(obs_i)))}], "facts": {}})
        store.add_run(eid, "safety_screen", "completed", len(hits), [], [],
                      [f"{len(hits)} instruction-like passage(s) found and treated as data."])
        store.safety_hits.append({"evidence_id": eid, "patterns": [h["pattern"] for h in hits]})
    else:
        store.add_run(eid, "safety_screen", "completed", 0)

    seen: set[tuple[str, str]] = set()
    for part in parts:
        unique = []
        for o in part["observations"]:
            sig = (o["kind"], o["value"])
            if o["kind"] in DEDUPED_KINDS and sig in seen:
                continue
            seen.add(sig)
            unique.append(o)
        ids = store.add_observations(eid, unique)
        # Map original indexes (possibly deduped) to ids; a deduped observation maps to its first id.
        first_id = {(o["kind"], o["value"]): oid for o, oid in zip(unique, ids)}
        for flag in part["flags"]:
            refs = []
            for i in flag.get("obs", []):
                o = part["observations"][i]
                oid = first_id.get((o["kind"], o["value"]))
                if oid:
                    refs.append(oid)
            store.add_finding(flag["rule_id"], flag["title"], flag["description"], flag["severity"],
                              [eid], refs, flag["key"])

    store.add_observations(eid, [{"kind": "analysis_note", "value": "analysis facts",
                                  "detail": notes}])
    return "analyzed"


def _post_rules(conn: sqlite3.Connection, store: _Store) -> None:
    """Rules that look across all observations: URL structure and indicator-list matches."""
    urls: dict[str, int] = {}
    iocs: dict[str, list[int]] = {}
    for o in list(store.observations):
        kind, eid = o["kind"], o["evidence_id"]
        if kind == "url":
            urls[eid] = urls.get(eid, 0) + 1
            res = url_analyzer.analyze_url(o["value"])
            sev = url_analyzer.url_severity(res)
            if sev:
                title = {"medium": "Suspicious URL structure", "low": "Several weak URL signals",
                         "info": "One ambiguous URL signal"}[sev]
                reasons = "; ".join(url_analyzer.describe_flags(res))
                store.add_finding("R-URL-001", title,
                                  f"{o['value']} — {reasons}. The URL was parsed only and never visited.",
                                  sev, [eid], [o["id"]], o["value"])
        if kind in ("domain", "ip", "file_hash"):
            hit = ioc.lookup(conn, o["value"], kind)
            iocs.setdefault(eid, [0, 0])[0] += 1
            if hit:
                iocs[eid][1] += 1
            if hit:
                shown = o["value"] if len(o["value"]) <= 40 else o["value"][:16] + "…"
                store.add_finding(
                    "R-IOC-001", f"Listed indicator: {shown}",
                    f"{kind.replace('_', ' ')} '{o['value']}' is listed as: {hit['label']}. The list is "
                    "synthetic and local; it is not a live threat feed.", "high", [eid], [o["id"]],
                    o["value"])
        if kind == "network_connection":
            d = o["detail"]
            dst = d.get("dst_ip")
            hit = ioc.lookup(conn, dst, "ip") if dst else None
            if hit:
                outcome = d.get("outcome") or "not recorded"
                blocked = outcome in {"blocked", "denied", "dropped", "reset", "rejected"}
                store.add_finding(
                    "R-NET-001", "Connection to an indicator-listed destination",
                    f"Record {d.get('row')} shows a connection to {dst} ({hit['label']}). Recorded outcome: "
                    f"{outcome}. A recorded connection does not show what data, if any, was exchanged.",
                    "medium" if blocked else "high", [eid], [o["id"]], f"{dst}:{outcome}")
    _record_post_runs(store, urls, iocs)


def _record_post_runs(store: _Store, urls: dict, iocs: dict) -> None:
    for eid, n in sorted(urls.items()):
        fids = [f["id"] for f in store.findings if f["rule_id"] == "R-URL-001" and eid in f["evidence_ids"]]
        store.add_run(eid, "url_analyzer", "completed", n, [], fids, ["URLs were parsed offline and never visited."])
    for eid, (checked, matched) in sorted(iocs.items()):
        fids = [f["id"] for f in store.findings if f["rule_id"] in ("R-IOC-001", "R-NET-001")
                and eid in f["evidence_ids"]]
        store.add_run(eid, "ioc_analyzer", "completed", checked, [], fids,
                      [f"{matched} of {checked} indicator(s) matched the local synthetic list. "
                       "The list is not a live threat feed."])


def run_analysis(conn: sqlite3.Connection, incident_id: str, actor: str = "analyst",
                 fail_analyzers: frozenset = frozenset()) -> dict:
    conn.execute("DELETE FROM analysis_runs WHERE incident_id = ?", (incident_id,))
    conn.execute("DELETE FROM correlations WHERE incident_id = ?", (incident_id,))
    conn.execute("DELETE FROM findings WHERE incident_id = ?", (incident_id,))
    conn.execute("DELETE FROM observations WHERE incident_id = ?", (incident_id,))

    store = _Store(incident_id, frozenset(fail_analyzers))
    evidence = conn.execute("SELECT * FROM evidence WHERE incident_id = ? ORDER BY id", (incident_id,)).fetchall()
    status: dict[str, str] = {}
    for ev in evidence:
        status[ev["id"]] = _analyze_evidence(conn, store, ev)

    _post_rules(conn, store)
    links = correlate([o for o in store.observations if o["kind"] != "analysis_note"])

    ts = now_iso()
    for o in store.observations:
        conn.execute(
            "INSERT INTO observations (id, incident_id, evidence_id, kind, value, ts, detail) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (o["id"], incident_id, o["evidence_id"], o["kind"], o["value"], o["ts"], json.dumps(o["detail"])),
        )
    for f in store.findings:
        conn.execute(
            "INSERT INTO findings (id, incident_id, rule_id, title, description, severity, classification, "
            "evidence_ids, observation_ids, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (f["id"], incident_id, f["rule_id"], f["title"], f["description"], f["severity"],
             f["classification"], json.dumps(f["evidence_ids"]), json.dumps(f["observation_ids"]), ts),
        )
    for n, c in enumerate(links, start=1):
        conn.execute(
            "INSERT INTO correlations (id, incident_id, link_type, classification, rule_id, link_key, obs_a, "
            "obs_b, evidence_a, evidence_b, explanation) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (f"CR-{n:03d}", incident_id, c["link_type"], c["classification"], c["rule_id"], c["link_key"],
             c["obs_a"], c["obs_b"], c["evidence_a"], c["evidence_b"], c["explanation"]),
        )
    for r in store.runs:
        conn.execute(
            "INSERT INTO analysis_runs (id, incident_id, evidence_id, analyzer, analyzer_version, status, "
            "observations, indicators, findings, warnings, errors, timestamp) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (r["analysis_id"], incident_id, r["evidence_id"], r["analyzer"], r["analyzer_version"], r["status"],
             r["observations"], json.dumps(r["indicators"]), json.dumps(r["findings"]), json.dumps(r["warnings"]),
             json.dumps(r["errors"]), r["timestamp"]))
    for eid, st in status.items():
        conn.execute("UPDATE evidence SET analysis_status = ? WHERE incident_id = ? AND id = ?",
                     (st, incident_id, eid))

    by_sev = {s: sum(1 for f in store.findings if f["severity"] == s) for s in SEVERITY_RANK}
    summary = {
        "evidence_analyzed": sum(1 for s in status.values() if s == "analyzed"),
        "evidence_failed": sum(1 for s in status.values() if s == "failed"),
        "observations": sum(1 for o in store.observations if o["kind"] != "analysis_note"),
        "findings": len(store.findings), "findings_by_severity": by_sev, "correlations": len(links),
        "analyzer_runs": len(store.runs), "analyzer_failures": sum(1 for r in store.runs if r["status"] == "failed"),
    }
    if store.safety_hits:
        audit.record(conn, incident_id, "system", "safety_screen",
                     {"outcome": "instruction-like text found in evidence; treated as data, no action taken",
                      "evidence": store.safety_hits})
    audit.record(conn, incident_id, actor, "analysis_completed", summary)
    return summary
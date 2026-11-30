"""Read-only view of one incident's stored analysis, shared by every reasoning module.

Reasoning never reads uploaded files. It only reads what the analysis stage recorded
(observations, findings, correlations), so every statement can be traced to those rows.
"""
import json
import sqlite3
from dataclasses import dataclass

from ..analysis.ioc import IP_RE

SEV = {"info": 0, "low": 1, "medium": 2, "high": 3}
ALLOWED = {"allowed", "success", "permitted", "established", "accept", "accepted"}
BLOCKED = {"blocked", "denied", "dropped", "reset", "rejected"}


@dataclass
class Ctx:
    incident: dict
    evidence: list[dict]
    obs: list[dict]
    findings: list[dict]
    corr: list[dict]

    # ---- lookups ----
    def kind(self, *kinds: str, evidence_ids: set[str] | None = None) -> list[dict]:
        return [o for o in self.obs if o["kind"] in kinds and (evidence_ids is None or o["evidence_id"] in evidence_ids)]

    def find(self, *rules: str, evidence_ids: set[str] | None = None, min_severity: str = "info") -> list[dict]:
        floor = SEV[min_severity]
        return [f for f in self.findings
                if f["rule_id"] in rules and SEV[f["severity"]] >= floor
                and (evidence_ids is None or set(f["evidence_ids"]) & evidence_ids)]

    def obs_by_id(self) -> dict[str, dict]:
        return {o["id"]: o for o in self.obs}

    def evidence_ids(self) -> set[str]:
        return {e["id"] for e in self.evidence}

    # ---- email context ----
    @property
    def email_obs(self) -> list[dict]:
        return self.kind("email_message")

    @property
    def email_evidence(self) -> set[str]:
        return {o["evidence_id"] for o in self.email_obs}

    @property
    def email_ts(self) -> str | None:
        times = [o["ts"] for o in self.email_obs if o["ts"]]
        return min(times) if times else None

    def email_urls(self) -> list[dict]:
        return self.kind("url", evidence_ids=self.email_evidence)

    def email_domains(self) -> set[str]:
        """Domains of URLs in the email. Taken from the URL observations themselves, because a domain
        also used by the sender is stored once and would lose its 'came from a URL' marker."""
        out = set()
        for u in self.email_urls():
            host = u["detail"].get("host")
            if host and not IP_RE.fullmatch(host):
                out.add(host)
        return out

    def attachments(self) -> list[dict]:
        return self.kind("attachment", evidence_ids=self.email_evidence)

    # ---- correlation helpers ----
    def links_between(self, group_a: set[str], link_types: tuple[str, ...] | None = None) -> list[dict]:
        """Correlations with one end inside group_a and the other end outside it."""
        out = []
        for c in self.corr:
            if link_types and c["link_type"] not in link_types:
                continue
            a_in, b_in = c["evidence_a"] in group_a, c["evidence_b"] in group_a
            if a_in != b_in:
                out.append(c)
        return out

    def linked_evidence(self, group: set[str], link_types: tuple[str, ...] = ("direct", "contextual")) -> set[str]:
        out: set[str] = set()
        for c in self.links_between(group, link_types):
            out |= {c["evidence_a"], c["evidence_b"]}
        return out - group

    # ---- telemetry presence ----
    def has_endpoint(self) -> bool:
        return bool(self.kind("endpoint_event"))

    def has_network(self) -> bool:
        return bool(self.kind("network_connection", "dns_query"))

    def has_dns(self) -> bool:
        return bool(self.kind("dns_query"))


def load_ctx(conn: sqlite3.Connection, incident_id: str) -> Ctx:
    incident = dict(conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone())
    evidence = [dict(r) for r in conn.execute(
        "SELECT id, source_type, filename, sha256, received_at, analysis_status, trust_status, provenance "
        "FROM evidence WHERE incident_id = ? ORDER BY id", (incident_id,))]
    obs = []
    for r in conn.execute("SELECT id, evidence_id, kind, value, ts, detail FROM observations "
                          "WHERE incident_id = ? ORDER BY id", (incident_id,)):
        d = dict(r)
        d["detail"] = json.loads(d["detail"])
        obs.append(d)
    findings = []
    for r in conn.execute("SELECT id, rule_id, title, description, severity, classification, evidence_ids, "
                          "observation_ids FROM findings WHERE incident_id = ? ORDER BY id", (incident_id,)):
        d = dict(r)
        d["evidence_ids"] = json.loads(d["evidence_ids"])
        d["observation_ids"] = json.loads(d["observation_ids"])
        findings.append(d)
    corr = [dict(r) for r in conn.execute(
        "SELECT id, link_type, classification, rule_id, link_key, obs_a, obs_b, evidence_a, evidence_b, "
        "explanation FROM correlations WHERE incident_id = ? ORDER BY id", (incident_id,))]
    return Ctx(incident, evidence, obs, findings, corr)

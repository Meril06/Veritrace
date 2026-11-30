"""Evidence Dependency Graph.

Nodes: evidence, findings, hypotheses, contradictions, gaps (evidence debt).
Edges say how one thing depends on another, so a conclusion can be traced back to its evidence:

  derived_from  evidence -> indicator or finding derived from it (source to result)
  supports      finding or evidence -> hypothesis it supports
  contradicts   finding, evidence or contradiction -> hypothesis it argues against
  related_to    evidence <-> evidence (labelled direct, contextual or temporal) and evidence -> contradiction
  weakens       gap -> hypothesis whose support depends on the missing evidence
  addresses     response action -> finding or gap it responds to (added by the graph endpoint)
  verified_by   response action -> its verification result (added by the graph endpoint)

Node types: evidence, indicator, finding, hypothesis, contradiction, gap, action, verification.
Observations are the rows listed inside each finding; they are not drawn as separate nodes.

Each node carries id, source, timestamp, observation text, uncertainty, provenance and a state
(observed, inferred, disputed or unverified).
"""
from .context import Ctx


def build(ctx: Ctx, hypotheses: list[dict], contradictions: list[dict], debt: list[dict]) -> dict:
    nodes: list[dict] = []
    edges: list[dict] = []
    seen_edges: set[tuple] = set()

    def node(id_, type_, label, state, source="", ts=None, text="", uncertainty="", provenance=""):
        nodes.append({"id": id_, "type": type_, "label": label, "state": state, "source": source, "ts": ts,
                      "text": text, "uncertainty": uncertainty, "provenance": provenance})

    def edge(src, dst, type_, label="", state="observed"):
        key = (src, dst, type_, label)
        if key in seen_edges:
            return
        seen_edges.add(key)
        edges.append({"id": f"E-{len(edges) + 1:03d}", "source": src, "target": dst, "type": type_,
                      "label": label, "state": state})

    for e in ctx.evidence:
        node(e["id"], "evidence", f"{e['id']} {e['filename']}", "observed", e["source_type"], e["received_at"],
             f"{e['source_type']} file, SHA-256 {e['sha256'][:16]}…",
             "Provenance unverified: the hash shows the stored bytes, not that the data is genuine.",
             f"{e['provenance']}, trust {e['trust_status']}")

    finding_ids = set()
    by_obs = ctx.obs_by_id()
    indicators: dict[tuple, str] = {}
    for f in ctx.findings:
        finding_ids.add(f["id"])
        obs_note = f" Observations: {', '.join(f['observation_ids'])}." if f["observation_ids"] else ""
        node(f["id"], "finding", f["title"], f["classification"], f["rule_id"], None, f["description"] + obs_note,
             f"Rule match over recorded data. Severity {f['severity']}.", "deterministic rule")
        if f["rule_id"] == "R-IOC-001":
            for oid in f["observation_ids"]:
                o = by_obs.get(oid)
                if not o:
                    continue
                key = (o["kind"], o["value"])
                if key not in indicators:
                    iid = f"IND-{len(indicators) + 1:03d}"
                    indicators[key] = iid
                    short = o["value"] if len(o["value"]) <= 28 else o["value"][:14] + "…"
                    node(iid, "indicator", f"{o['kind'].replace('_', ' ')} {short}", "observed",
                         "local synthetic list", None, f"{o['kind']} {o['value']} matches the local synthetic list.",
                         "The list is synthetic and local, not a live feed.", "indicator match")
                for ev in f["evidence_ids"]:
                    edge(ev, indicators[key], "derived_from")
                edge(indicators[key], f["id"], "derived_from")
        else:
            for ev in f["evidence_ids"]:
                edge(ev, f["id"], "derived_from")

    for c in ctx.corr:
        edge(c["evidence_a"], c["evidence_b"], "related_to", c["link_type"], c["classification"])

    for ct in contradictions:
        node(ct["id"], "contradiction", ct["claim"], "disputed", ct["rule_id"], None,
             f"{ct['conflict']} {ct['resolution']}", "Left unresolved on purpose.", "deterministic rule")
        for ev in ct["evidence_ids"]:
            edge(ev, ct["id"], "related_to", "conflict", "disputed")

    for g in debt:
        node(g["id"], "gap", g["gap"], "unverified", g["impact"], None, f"{g['why']} Next: {g['next_step']}",
             "Not known.", "evidence debt")

    for h in hypotheses:
        node(h["id"], "hypothesis", h["title"], "inferred", h["status"], None, h["statement"],
             h["status_note"], "rule-based scoring")
        for items, kind in ((h["support"], "supports"), (h["contradict"], "contradicts")):
            for it in items:
                state = "inferred" if it["basis"] == "inferred" else "observed"
                if it["finding_ids"]:
                    for fid in it["finding_ids"]:
                        if fid in finding_ids:
                            edge(fid, h["id"], kind, "", state)
                elif it["contradiction_ids"]:
                    for cid in it["contradiction_ids"]:
                        edge(cid, h["id"], "contradicts", "", "disputed")
                else:
                    for ev in it["evidence_ids"]:
                        edge(ev, h["id"], kind, ", ".join(it["correlation_ids"][:2]), state)
        for g in debt:
            if h["id"] in g["affects"] and g["impact"] in ("Critical", "High"):
                edge(g["id"], h["id"], "weakens", "", "unverified")

    return {"nodes": nodes, "edges": edges}

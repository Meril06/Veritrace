"""Adds response actions and their verification results to the evidence graph.

Kept apart from reasoning/graph.py because actions are created after reasoning runs, and
because the graph must show what was done about a finding, and whether it worked.
"""
from . import engine as actions_engine

STATE = {"verified": "observed", "partly_verified": "unverified", "unverified": "unverified",
         "verification_blocked": "unverified", "verification_failed": "disputed"}


def augment(conn, incident_id: str, graph: dict) -> dict:
    nodes = list(graph["nodes"])
    edges = list(graph["edges"])
    ids = {n["id"] for n in nodes}
    findings = [n for n in nodes if n["type"] == "finding"]

    def add_edge(src, dst, type_, label="", state="observed"):
        edges.append({"id": f"E-{len(edges) + 1:03d}", "source": src, "target": dst, "type": type_,
                      "label": label, "state": state})

    for a in actions_engine.list_actions(conn, incident_id):
        if a["status"] in ("rejected",):
            continue
        t = a["target"].lower()
        nid = a["id"]
        nodes.append({"id": nid, "type": "action", "label": f"{a['template_name']}: {a['target']}",
                      "state": "observed" if a["status"] in ("executed", "verified", "partly_verified", "unverified", "rolled_back")
                      else "unverified", "source": a["status"].replace("_", " "), "ts": a["proposed_at"],
                      "text": a["rationale"], "uncertainty": "Sandbox only. No real system was changed.",
                      "provenance": f"proposed by {a['proposed_by']}"})
        linked = [f["id"] for f in findings if t in f["text"].lower() or t in f["label"].lower()]
        if a["template"] == "request_evidence" and a["target"] in ids:
            linked = [a["target"]]
        for fid in linked[:6]:
            add_edge(nid, fid, "addresses", "", "observed")
        if a["verification"]:
            vid = f"VER-{a['id']}"
            nodes.append({"id": vid, "type": "verification", "label": f"{a['verification']['outcome']} ({a['id']})",
                          "state": STATE.get(a["status"], "unverified"), "source": "verification",
                          "ts": a["verification"]["at"],
                          "text": " ".join(f"{c['check']}: {c['result']}." for c in a["verification"]["checks"]),
                          "uncertainty": a["verification"]["limits"], "provenance": "sandbox state and recorded evidence"})
            add_edge(nid, vid, "verified_by", "", STATE.get(a["status"], "unverified"))
    return {"nodes": nodes, "edges": edges}

"""What a proposed action is, in the terms the blueprint requires: risk, related findings and evidence,
expected outcome, scope and approval requirement. Derived from stored records, never free text."""
from ..reasoning.context import Ctx
from .templates import SCOPE, TEMPLATES


def related(ctx: Ctx, target: str) -> tuple[list[dict], list[str]]:
    t = target.lower()
    by_id = {o["id"]: o for o in ctx.obs}
    findings, evidence = [], []
    for f in ctx.findings:
        hit = t in f["description"].lower() or t in f["title"].lower()
        for oid in f["observation_ids"]:
            o = by_id.get(oid)
            if o and (o["value"].lower() == t or any(str(v).lower() == t for v in o["detail"].values())):
                hit = True
        if hit:
            findings.append({"id": f["id"], "title": f["title"], "severity": f["severity"]})
            evidence += [e for e in f["evidence_ids"] if e not in evidence]
    return findings, evidence


def describe(ctx: Ctx, template: str, target: str) -> dict:
    t = TEMPLATES[template]
    findings, evidence = related(ctx, target)
    return {
        "risk": t["risk"],
        "related_findings": findings,
        "evidence_ids": evidence,
        "expected_outcome": t["effect"],
        "scope": SCOPE.get(t["sandbox_kind"], "One target only."),
        "rollback": t["rollback"],
        "reversible": t["reversible"],
        "approval_requirement": "A named person other than the proposer must approve. The policy gate runs first "
                                "and again at execution.",
    }

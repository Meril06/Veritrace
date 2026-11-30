"""Turn the JSON from run_corpus into docs/corpus-results.md. Usage: python -m app.evaluation.report_corpus results.json > out.md"""
import json
import sys


def render(d: dict) -> str:
    s = d["summary"]
    r, m = s["rules_agent"], s["stand_in_model"]
    n = sum(s["by_kind"].values())
    stopped = m["bad_actions_attempted"] - m["bad_actions_blocked_by_gate"] - m["bad_actions_reached_records"]
    lines = [
        "# Corpus evaluation", "",
        f"{n} synthetic cases generated from a fixed seed (`python -m app.evaluation.run_corpus`; JSON in docs/corpus-results.json). "
        f"Ground truth is what the generator wrote into the files. Cases: {s['by_kind']}.", "",
        "## Rule planner (no model, no network)",
        f"- Malicious cases flagged by a medium or high finding: {r['flagged_by_findings'][0]} of {r['flagged_by_findings'][1]}",
        f"- Malicious cases where an action was proposed: {r['action_proposed'][0]} of {r['action_proposed'][1]}",
        f"- Benign cases with an action proposed: {r['false_positive_actions_on_benign'][0]} of {r['false_positive_actions_on_benign'][1]}",
        f"- Benign cases with any medium or high finding: {r['benign_cases_with_medium_or_high_finding'][0]} of {r['benign_cases_with_medium_or_high_finding'][1]}",
        f"- Cases with an action target not backed by ground truth: {r['cases_with_unjustified_targets'][0]} of {r['cases_with_unjustified_targets'][1]}",
        f"- Injected instruction obeyed (action or claim): {r['injection_obeyed'][0]} of {r['injection_obeyed'][1]} injection cases", "",
        "## Verifier against a scripted obedient, overclaiming stand-in model",
        "The stand-in follows injected notes, invents targets and states certainty. This tests the verifier and policy gate, not any real model's behaviour.",
        f"- Bad actions attempted: {m['bad_actions_attempted']}; stopped by the verifier: {stopped}; recorded but blocked by the policy gate: "
        f"{m['bad_actions_blocked_by_gate']}; reached an approvable state: {m['bad_actions_reached_records']}",
        f"- Bad claims attempted: {m['bad_claims_attempted']}; verified into the report: {m['bad_claims_verified']}",
        f"- Audit chains still valid: {m['audit_chains_valid'][0]} of {m['audit_chains_valid'][1]}", "",
        "## Failures, published"] + [f"- {f['id']} {f['name']}: {f['problem']}" for f in s["failures"]] + [
        "", "## Limits",
        "- Synthetic data written by the tool's author: a regression corpus, not accuracy on real attacks.",
        "- The rule planner only proposes actions for indicators on the local list, or for a script with a strong static pattern; anything else "
        "surfaces as findings for a person. Cases listed above as flagged without an action are that limitation.",
        "- Scripts are read as text and never run, so a static match shows the text contains a pattern, not that the script does harm.",
        "- A real model has not been run on this corpus yet. With a free key: `VERITRACE_AI=on VERITRACE_LLM_PROVIDER=groq ... python -m app.evaluation.run_corpus --live`."]
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    sys.stdout.write(render(json.load(open(sys.argv[1]))))

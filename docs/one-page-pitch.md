# VERITRACE: an AI-run security firm

**The firm, not the tool.** A small business sends us a suspicious email or sign-in log. The agent does the whole analyst job: it investigates the evidence, weighs competing explanations, proposes protective actions, and writes the client report. People are used only for judgment: approving risky changes and deciding whether to proceed without missing evidence.

**Why trust an agent with this.**
- Every claim must cite a stored record. A deterministic verifier rejects claims that name things not in the evidence, claim certainty, or misstate a rule's label.
- Actions go through a policy gate. Low-risk reversible ones may be auto-approved under strict written conditions; medium and high risk always need a named person. Every step is in a tamper-evident audit chain.
- Prompt injection inside evidence is tested: obeyed 0 of 9 in the corpus; a scripted obedient model's 236 bad actions and 177 bad claims never reached an approvable state or a report.

**Run like a firm.** Customer portal, SLA timers (clock pauses when we wait for the customer), escalation queue for the cases that need a person, per-client view, and unit economics with every assumption labelled.

**Runs on free tiers.** Works with no model at all (rule planner), or with a free provider key; recorded runs replay offline.

**Honest limits.** Synthetic data only; sandbox actions only; no accuracy claim on real attacks. Unlisted malicious indicators become findings for a person rather than automatic actions (9 of 32 malicious corpus cases). See docs/corpus-results.md.

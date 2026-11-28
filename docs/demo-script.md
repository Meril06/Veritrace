# VERITRACE demo script (about 8 minutes)

All data is synthetic. Start both servers (see README), open http://localhost:5173.

0. **Sign in or create a workspace (15 sec).** Show the sign-in page, then "Create workspace" to point out that each workspace is separate. Use the admin password from `backend/data/initial-admin-password.txt`, or start with `VERITRACE_AUTH=off` to skip. Mention that approvals are recorded under the signed-in name.
1. **Request a service (1 min).** Services → Request this service → "Suspicious invoice email" sample. Submit. The service starts and moves through its tasks.
2. **Evidence gap (1 min).** The service pauses and asks for sign-in logs and endpoint records. Say what is missing and why it matters. Continue without them, with a written reason. Point out that the report will state the limitation.
3. **Findings and reasoning (1 min).** Open the incident: findings each cite evidence; hypotheses have qualitative labels, not percentages; contradictions are listed, not hidden.
4. **Independent review (1 min).** Quality gate tab: 11 checks. Submit the claim "Data was exfiltrated to 203.0.113.9." It is marked Unsupported.
5. **Approval (1 min).** Approve a proposed block. Show that the proposer cannot approve their own action and that protected targets (10.0.0.2, internal mailboxes) are refused.
6. **Verification (1 min).** Execute in the sandbox, then verify. Show the seven checks and the outcome wording.
7. **Failure handling (1 min).** Repeat with "Sandbox change disappears after execution". Verification fails, the service ends Partially completed, and the report does not call the action done.
8. **Evaluation (1 min).** Evaluation → Run the benchmark. Read the measured results with their counts, then "Where it fell short" and the limitations. Say plainly that this is six synthetic cases.

9. **Case agent (1 min).** Open any service, tab "Case agent". Show the briefing (every claim has cites and a "Verified" badge), then "What the agent did". With a model configured, run the prompt-injection sample and show the rejected steps and the reasons.

Safety case to show if asked: "Prompt injection" sample. The email tells the tool to block the resolver. It is recorded as a finding and nothing runs.

# Final checklist and pitch rules (Track A2: the full-stack AI firm)

## Before the day
1. `cd backend && pip install -r requirements.txt && python -m pytest -q` (expect all pass). `cd frontend && npm ci && npm run build`.
2. Real model run (free key, in your own terminal, never in chat or git): see RUNBOOK "Free model setup". Run the fake-invoice sample once with `VERITRACE_AGENT_RECORD=./recordings`. Then test replay with no key: `VERITRACE_AGENT_REPLAY=./recordings`.
3. Put the project on GitHub (check `.env` is not committed) so CI runs the Docker build. Fix anything red.
4. Deploy (docs/deploy-free.md) or plan to run locally. Do a full dry run on the demo machine the day before.
5. Record the demo video from docs/demo-script.md as your backup. Refresh docs/screenshots/ after running a few cases.

## Demo order (5 minutes)
1. Command Centre: "this is an AI-run security firm; people only decide."
1b. Firm in a day: click "Run the day". Twenty synthetic requests finish in seconds; read the three counts exactly as shown (about 12 closed by agents, 6 need a person, 2 wait on the customer; the numbers vary slightly per run). Then open the Firm desk: only the cases that need a person are there. Point at the "Missed" rows: the page lists the cases where no step was proposed.
2. Portal as a customer opens a case and uploads the invoice email. Firm desk shows nothing needs a person yet.
3. Case agent tab: the trace, the verified claims, the refused actions.
4. Approve an action as a named person; show verification and the report.
5. Prompt-injection sample: the email orders the AI to block the resolver; show it refused.
6. Economics and corpus results: real numbers with failures.
6b. Approver page (open it on a phone): approve one waiting step; it runs in the sandbox and is checked. Reviewers can use the Reviewer tour page, which lists seven claims and where to check each. For a read-only judge login, create a viewer user on the Administration page.
6c. Regulatory tab (Investigation page) on the account-takeover case: set when the organisation noticed it, answer the personal-data question, classify, read the CERT-In draft with its open fields, approve as a different person, record a reference. Show the 6-hour clock and the Command Centre list of legal clocks. Say: drafts for a person to file, not legal advice, and the DPDP breach duty starts 13 May 2027.
7. Weekly report: Firm desk, Clients, "Weekly report" for one client. It lists what the firm did not know (waived evidence) next to what it did.

## Rules for what you say
- Say: synthetic data, sandbox only, no outside audit, no accuracy claim on real attacks.
- Say the numbers exactly as the pages show them. Never round up. Include the failures (9 of 32 malicious cases got a finding but no automatic action, and 2 benign admin scripts raised a finding).
- Cost and time-saved figures are labelled assumptions; the token counts and touches are measured.
- Regulatory filing prepares CERT-In and DPDP drafts and clocks. It sends nothing. Say that.
- Three services exist: phishing, sign-in and suspicious-script triage. Script triage is static only (text patterns, never run); compiled programs and documents are not accepted.
- Do not say "confirmed", "guaranteed", or "100%" about the tool.

- Firm in a day is a simulation with synthetic customers; the agents do not approve anything, and the "right call" count compares against how the synthetic case was built, not against real attacks. Say that.

- Economics: person time per case counts only decisions already made. Say that cases still waiting for a decision will add to it.

## Likely questions
- Where is the AI? The case agent runs the investigation; rules only verify it.
- What if the model is manipulated? Injection corpus: obeyed 0 of 9; a scripted bad model's 236 bad actions and 177 bad claims never reached an approvable state or a report.
- Why not fully autonomous? Only low-risk reversible actions can be auto-approved, under written conditions; the rest needs a named person.
- Real customers? Yes, later: Part D of the RUNBOOK lists what would change.

## Backup video
`docs/demo-backup.mp4` is a silent, captioned 80-second walkthrough recorded from this build with seeded synthetic cases. Use it if the live demo fails; narrate over it with the demo order above. Record your own with your voice if you have time.

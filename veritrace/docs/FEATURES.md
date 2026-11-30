# VERITRACE: every feature, and how it works

All data is synthetic. Nothing runs real malware or touches a real system. Works with no key and no network.

## Run it
- Backend: `cd backend && pip install -r requirements.txt && uvicorn app.main:app` (http://localhost:8000)
- Frontend: `cd frontend && npm ci && npm run dev` (http://localhost:5173)
- Settings: edit `.env` in the project root (read automatically by the backend; ignored by git). It ships with every value blank, so the app runs on the rule planner.
- Optional free model: set `VERITRACE_AI=on`, `VERITRACE_LLM_PROVIDER=groq` (or gemini, cerebras, openrouter, github, ollama) and the key in `.env`, on your own computer only.
- Demo data: `VERITRACE_AUTH=off python -m app.seed_demo` on an empty data folder, or click Firm in a day.

## 1. The service firm (what a customer buys)
| Service | What the agents do |
|---|---|
| Phishing investigation | Reads the .eml, headers, links, attachments and network logs; finds indicators; weighs hypotheses; proposes protective steps |
| Suspicious sign-in investigation | Detects spraying, impossible travel and takeover patterns in sign-in records |
| Suspicious script triage | Reads a script as text only, never runs it; names download, execute, persistence, evasion, credential and obfuscation techniques; records the file's hash; proposes quarantine only for strong findings |
Each service is a fixed task plan (T-01 to T-15) with a state machine, SLA timing, a contract, a report and a fixed illustrative price.

## 2. How a case is handled
- Intake with hostile-input hardening (13 malicious .eml cases tested, scripts never executed).
- Analysis, correlation, an evidence graph, and competing hypotheses (H-A to H-E) with scores; "not enough evidence" is a real answer.
- The case agent: a toolbox, a deterministic verifier that rejects any claim or action not backed by evidence, and a rule planner. With a free model the model drives, and the rules stay the source of truth. Every step is traced.
- Policy gate (P-001 to P-010), response engine (propose, approve, execute in a sandbox, verify, roll back), autonomy tiers (only low-risk reversible steps can be auto-approved).
- A hash-chained audit ledger per case with a verify button. Roles: client, viewer, analyst, approver, admin. CSRF protection, per-workspace data.

## 3. The people side (judgment only)
- **Firm desk:** only the cases that need a person, with the reason, age and SLA status; client list.
- **Approve page (phone-friendly):** approve, run in the sandbox, verify, or reject, under a named person.
- **Requests inbox:** customer requests that came in through a public link wait here until a person accepts or declines.
- **Waived evidence:** every case that went ahead without requested evidence, who decided, why, and what the firm disclosed.

## 4. The customer side
- **Public intake link (no sign-in, token link):** a customer submits a request and watches status with a receipt code; nothing is analysed until a person accepts.
- **Live sign-in feed:** a customer's identity system posts batches with a secret token; new high findings add a request to the inbox. No action is ever taken from the feed.
- **Client portal:** a customer login sees only its own cases, can add evidence, and can continue without evidence (a disclosed waiver).
- **Weekly report:** cases opened and closed, protective steps applied or in review, median time to report, what the firm needs from the customer, and everything it did not know. Print or save as PDF.
- Webhook notices (Discord or Slack) with case id, customer and status only, never evidence.

## 5. Model-assisted helpers (all optional, all with a rule-based fallback)
- Intake helper, customer-explanation writer and reviewer. A model only drafts words; it never changes a finding, score, action or approval. Every text passes `guard.py` (rejects invented record IDs and "confirmed"), carries a label, and is recorded in the audit chain.
- Providers: Anthropic and free OpenAI-compatible presets (Groq, Cerebras, Gemini, OpenRouter, GitHub, Ollama) with retry, daily budget cap, and record/replay so a real run can be replayed with no key.

## 6. Proof for judges
- **Firm in a day:** 20 synthetic customer requests through the real pipeline in about 2 seconds; shows closed by agents, needs a person, waiting on the customer, and lists the misses.
- **Evaluation corpus:** 59 generated cases; rules flagged 32 of 32 malicious, 0 of 27 benign got actions, 0 of 9 prompt-injection cases were obeyed, and a stand-in obedient model's bad actions were stopped. Failures are published (`docs/corpus-results.md`).
- **Economics:** measured touches, tokens and time, labelled assumptions, and a side-by-side with an analyst working by hand. Free-tier cost is $0.
- **Simulation Lab and Evaluation pages**, **Reviewer tour** (seven claims and where to check each), a **replay tab** and a **reviewer card** on cases.

## 7. Interface
Your v2 design (cream, blue and clay, no gradients), a filing-tab side bar with live waiting counts, and the "firm floor" dashboard with four lanes: agents on it, needs a person, waiting on the customer, done. Works at phone width and respects reduced motion.

## 8. Tests, CI and deploy
- 385 backend tests (one skipped), frontend type-check and build, CI workflow (tests, corpus run, build, Docker build), Dockerfile and docker-compose with Caddy, free deploy guide (`docs/deploy-free.md`), final checklist (`docs/FINAL-CHECKLIST.md`), pitch, one-pager and a runbook.

## Known limits (say these before a judge asks)
- No accuracy claim on real attacks; the data is synthetic.
- The rule planner acts only on listed indicators; some malicious cases get a finding but no automatic step (the pages list them).
- A real free-model run and a Docker build have not been done in the build sandbox. Do them on your machine.
- Cost, time-saved and price figures are labelled assumptions.
- `docs/demo-backup.mp4` shows an earlier design; re-record it.

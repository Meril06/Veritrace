# Architecture

Principle: deterministic tools produce observations, an optional language model interprets them, a policy engine governs actions, and verification checks outcomes.

```
Intake -> Integrity layer -> Evidence store -> Deterministic analysis
       -> Correlation -> Dependency graph / Hypotheses / Evidence debt
       -> Independent review + Claim check -> Attack story
       -> Response planner -> Policy gate -> Approval -> Sandbox executor
       -> Verification -> Replay / Audit ledger -> Report
```

Everything above runs locally with SQLite. The language model is optional; with no provider configured the system uses rules and templates and returns the same data structures.

## Batch 1 components

| Component | File | Responsibility |
|---|---|---|
| Database | `backend/app/db.py` | SQLite connection, schema |
| Intake | `backend/app/intake.py` | Filename sanitising, type/size/content checks, hashing, storage, quarantine |
| Audit ledger | `backend/app/audit.py` | Hash-chained events per incident, chain verification |
| Incidents API | `backend/app/routes_incidents.py` | Create/list/get/update incidents, stats, activity |
| Evidence API | `backend/app/routes_evidence.py` | Upload, list, audit view and verify |

## Batch 2 components

| Component | File | Responsibility |
|---|---|---|
| Email analyzer | `backend/app/analysis/email_analyzer.py` | Headers, URLs, attachments (hashed, never opened), claimed auth results |
| URL analyzer | `backend/app/analysis/url_analyzer.py` | Structure flags, tiered severity, never fetches |
| Log analyzer | `backend/app/analysis/log_analyzer.py` | CSV/JSON network and endpoint events |
| File analyzer | `backend/app/analysis/file_analyzer.py` | Text rules, optional YARA (`backend/app/rules/`) |
| Indicators | `backend/app/analysis/ioc.py` | Extraction, synthetic local list |
| Correlation | `backend/app/analysis/correlate.py` | Direct, contextual, temporal links |
| Pipeline | `backend/app/analysis/pipeline.py` | Integrity re-check, run analyzers, findings, persist, audit |
| API | `backend/app/routes_analysis.py` | analyze, observations, findings, correlations, ioc-list |

Analyzers are pure functions that return observations and rule flags. Only the pipeline touches the database, so every rule is unit-testable. Re-running analysis replaces derived rows and never changes evidence.

## Batch 3 components

| Component | File | Responsibility |
|---|---|---|
| Context | `backend/app/reasoning/context.py` | Read-only view of stored observations, findings, correlations |
| Contradictions | `backend/app/reasoning/contradictions.py` | CON-001 to CON-005: conflicts and unconfirmed claims |
| Evidence debt | `backend/app/reasoning/debt.py` | Gaps, impact, escalation to Critical |
| Hypotheses | `backend/app/reasoning/hypotheses.py` | H-A/H-B/H-C weighted rule scoring and labels |
| Claims | `backend/app/reasoning/claims.py` | Claim-type patterns and verdicts |
| Story | `backend/app/reasoning/story.py` | Templated, labelled timeline |
| Reviewer | `backend/app/reasoning/reviewer.py` | Re-verifies stories, hypotheses and claims from stored rows |
| Graph | `backend/app/reasoning/graph.py` | Nodes and typed edges for the dependency graph |
| Engine | `backend/app/reasoning/engine.py` | Versioned runs, input digest, staleness, claim storage, audit events |
| API | `backend/app/routes_reasoning.py` | reason, reasoning, versions, claims |

Reasoning never reads uploaded files and never calls a model. Every statement cites rows from the analysis stage.

## Response components

| Component | File | Responsibility |
|---|---|---|
| Templates | `backend/app/response/templates.py` | Fixed action list, risk, effect, reversal |
| Policy gate | `backend/app/response/policy.py` | Rules P-001 to P-010, override rules |
| Sandbox | `backend/app/response/sandbox.py` | Simulated state table |
| Lifecycle | `backend/app/response/engine.py` | Propose, approve, execute, verify, roll back, proof |
| Replay | `backend/app/response/replay.py` | What was known at each decision |
| API | `backend/app/routes_response.py` | actions, sandbox, replay, templates |

Status flow: proposed, then pending approval or blocked, then approved, executed, and verified, partly verified or failed. A refused execution still writes its audit event before the error is returned.

## Service Manager components

| Component | Role |
|---|---|
| `service/catalogue.py` | Services offered; only workflows that run end to end are Available |
| `service/contract.py` | Builds the service contract and the 15-task phishing plan |
| `service/manager.py` | State machine: tasks, bounded retry, fallback, pauses, QA rounds, completion assessment |
| `routes_service.py` | `/api/catalogue`, `/api/services`, advance, continue-without-evidence |

Tables: `services`, `service_tasks`, `service_events`. The manager never writes outside the existing components; it calls analysis, reasoning, QA and the response engine, so every rule they enforce still applies (policy gate, separate approver, verification).

## Case agent

| Component | File | Responsibility |
|---|---|---|
| Toolbox | `backend/app/agent/toolbox.py` | The agent's ten tools over the existing deterministic components; writes every call to the trace |
| Verifier | `backend/app/agent/verifier.py` | Checks each claim and proposal against stored records; no model |
| Drivers | `backend/app/agent/drivers.py` | `drive_llm` (model chooses tool calls) and `drive_rules` (fixed script, same tools) |
| Runner | `backend/app/agent/runner.py` | Mode choice, fallback to rules on any model failure, run and trace storage, trace hash into the audit chain |
| API | `backend/app/routes_agent.py` | status, run, runs, run trace, per-service run |

The service manager's response-planning task (T-10) is run by the agent. The agent can only read records and propose actions; it cannot approve, execute or roll back. Proposals pass the verifier, then the policy gate (P-001 to P-010), then a named human approver. Evidence text reaches the model only as tool output marked untrusted; an instruction hidden in evidence cannot name a new target because targets must already be recorded. Tables: `agent_runs`, `agent_steps`.

## Autonomy tiers

`backend/app/autonomy.py` decides which agent proposals the named policy `policy:autonomy-v1` may approve (admin setting, default manual). Tier 1 (low risk) only, and only when all of C1 to C7 hold: tiered mode, low risk and reversible, gate passed with no failed rule, proposed by the case agent, leading hypothesis Strongly supported, a high-severity finding names the target (for blocks), and fewer than 8 policy approvals on the incident. Tier 2 and 3 always need a person. The reserved `policy:` prefix cannot be used by a person. Each policy approval writes `action_auto_approved` with its conditions to the audit chain. `backend/app/metrics.py` counts human touches (approvals, rejections, customer waivers) against the manual baseline; `GET /api/firm/metrics` and the Command Centre "Firm performance" panel show them.

## Audit ledger

`H_i = SHA256(H_(i-1) || canonical_json(event_i))`, per incident, starting from 64 zeros. Verification recomputes the chain and reports the first broken sequence number.

## Security boundaries

- Uploaded files are never executed, imported, or opened by anything except a plain byte or text reader.
- Evidence text is untrusted data. It is never used as instructions for any agent.
- No arbitrary shell commands, no external scanning, no actions on real systems.
- Authorization is enforced in the backend, not by hiding buttons.

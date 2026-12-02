import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import {
  Claim,
  ClaimVerdict,
  QAIssue,
  QARun,
  DebtItem,
  Hypothesis,
  ReasoningPayload,
  StoryEntry,
  SupportItem,
  api,
} from "../api";
import { Btn, TabPanel, Tabs, motion } from "../motion";
import { Badge, BadgeKind, Empty, ErrorBox, Loading, Section, TableWrap, fmtTime, useLoad, CaseBand } from "../ui";
import { Stamp } from "../viz";
import EvidenceGraph from "./EvidenceGraph";
import AssessmentPanel from "./AssessmentPanel";
import BriefCard from "./BriefCard";
import ReviewerCard from "./ReviewerCard";
import RegulatoryPanel from "./Regulatory";
import { can, useAuth } from "../auth";

type Tab = "assessment" | "story" | "graph" | "arena" | "debt" | "conflicts" | "review" | "claims" | "qa" | "regulatory";

const TABS: { id: Tab; label: string }[] = [
  { id: "assessment", label: "Risk assessment" },
  { id: "story", label: "Attack story" },
  { id: "graph", label: "Evidence graph" },
  { id: "arena", label: "Hypotheses" },
  { id: "debt", label: "Evidence debt" },
  { id: "conflicts", label: "Contradictions" },
  { id: "review", label: "Reviewer" },
  { id: "claims", label: "Claim check" },
  { id: "qa", label: "Quality gate" },
  { id: "regulatory", label: "Regulatory" },
];

const LABEL_KIND: Record<StoryEntry["label"], BadgeKind> = {
  Observed: "observed",
  Inferred: "inferred",
  Unverified: "unverified",
  Contradicted: "contradicted",
};

const STAMP_TONE: Record<string, "blue" | "clay" | "ink" | "sky"> = {
  "Strongly supported": "blue", Supported: "blue", Unresolved: "sky", Contradicted: "clay", Rejected: "ink",
};


const VERDICT_KIND: Record<ClaimVerdict, BadgeKind> = {
  Supported: "verified",
  "Partly supported": "inferred",
  Overstated: "attention",
  Unsupported: "attention",
  Contradicted: "failed",
  "Cannot assess": "unverified",
};

const IMPACT_KIND: Record<DebtItem["impact"], BadgeKind> = {
  Critical: "severe",
  High: "attention",
  Medium: "neutral",
};

function Refs({ ids }: { ids: string[] }) {
  return ids.length ? <span className="mono text-xs">{ids.join(", ")}</span> : null;
}

/* ---------------- Attack story ---------------- */
function Story({ story }: { story: StoryEntry[] }) {
  return (
    <ol className="relative ml-2 border-l-2 border-mist pl-6 space-y-4">
      {story.map((e) => (
        <motion.li
          key={e.id}
          className="relative"
          initial={{ opacity: 0, y: 4 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.16 }}
        >
          <span
            className={`absolute -left-[31px] top-1.5 w-2.5 h-2.5 border ${
              e.label === "Observed"
                ? "bg-blue border-blue"
                : e.label === "Contradicted"
                  ? "bg-clay border-clay"
                  : "bg-paper border-ink"
            }`}
          />
          <div className="card p-3">
            <div className="flex flex-wrap items-center gap-2 mb-1">
              <Badge kind={LABEL_KIND[e.label]}>{e.label}</Badge>
              <span className="font-medium">{e.title}</span>
              <span className="mono text-xs">
                {e.ts ? fmtTime(e.ts) : "No timestamp"}
                {e.time_basis === "inferred" && " (time taken from the email)"}
              </span>
            </div>
            <p className="text-xs mb-1">Certainty: {e.certainty}</p>
            <p>{e.statement}</p>
            <p className="text-xs mt-1">
              <span className="mono">{e.id}</span> · basis: {e.basis} · evidence{" "}
              <Refs ids={e.evidence_ids} />
              {e.finding_ids.length > 0 && (
                <>
                  {" "}
                  · findings <Refs ids={e.finding_ids} />
                </>
              )}
              {e.correlation_ids.length > 0 && (
                <>
                  {" "}
                  · links <Refs ids={e.correlation_ids} />
                </>
              )}
            </p>
          </div>
        </motion.li>
      ))}
    </ol>
  );
}

/* ---------------- Hypothesis arena ---------------- */
function Items({ items, title }: { items: SupportItem[]; title: string }) {
  if (!items.length) return null;
  return (
    <div className="mt-3">
      <div className="text-xs font-medium mb-1">{title}</div>
      <ul className="space-y-2">
        {items.map((i, k) => (
          <li key={k} className="border-l-2 border-mist pl-2">
            <div className="text-sm">{i.text}</div>
            <div className="text-xs">
              {i.basis} · weight {i.weight} · <Refs ids={[...i.evidence_ids, ...i.finding_ids]} />
            </div>
          </li>
        ))}
      </ul>
    </div>
  );
}

function Arena({ hyps, note }: { hyps: Hypothesis[]; note: string }) {
  return (
    <>
      <p className="mb-3">
        {note} Support counts weak 1, moderate 2, strong 3. No hypothesis is ever called confirmed.
      </p>
      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
        {hyps.map((h) => (
          <div key={h.id} className="card p-4">
            <div className="flex items-center justify-between gap-2 mb-1">
              <span className="mono">{h.id}</span>
              <Stamp tone={STAMP_TONE[h.status] ?? "sky"}>{h.status}</Stamp>
            </div>
            <h3 className="font-serif text-lg mb-1">{h.title}</h3>
            <p className="text-sm">{h.statement}</p>
            <p className="text-xs mt-2">
              Support {h.support_score} · Contradiction {h.contradict_score}
            </p>
            <p className="text-sm mt-2">{h.status_note}</p>
            <Items items={h.support} title="Supporting" />
            <Items items={h.contradict} title="Against" />
            {h.missing.length > 0 && (
              <div className="mt-3">
                <div className="text-xs font-medium mb-1">Missing</div>
                <ul className="list-disc ml-4 text-sm">
                  {h.missing.map((m, k) => (
                    <li key={k}>{m}</li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        ))}
      </div>
    </>
  );
}

/* ---------------- Evidence debt ---------------- */
function Debt({ items }: { items: DebtItem[] }) {
  if (!items.length) return <Empty>No evidence gaps were found for this case.</Empty>;
  return (
    <TableWrap>
      <table>
        <thead>
          <tr>
            <th>Impact</th>
            <th>Gap</th>
            <th>Why it matters</th>
            <th>Recommended evidence</th>
            <th>Status</th>
            <th>Blocks completion</th>
          </tr>
        </thead>
        <tbody>
          {items.map((g) => (
            <tr key={g.id} className={g.impact === "Critical" ? "border-l-4 border-l-clay" : ""}>
              <td>
                <Badge kind={IMPACT_KIND[g.impact]}>{g.impact}</Badge>
                <div className="mono text-xs mt-1">{g.id}</div>
              </td>
              <td className="font-medium">{g.gap}</td>
              <td>{g.why}</td>
              <td>
                {g.recommended_evidence}
                <div className="text-xs">Relates to {g.affects.join(", ")}. </div>
                <div className="text-xs">{g.obtainable ? "Realistic to obtain" : "May not be obtainable"}</div>
              </td>
              <td>{g.status}</td>
              <td>{g.blocks_completion ? "Yes" : "No"}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </TableWrap>
  );
}

/* ---------------- Contradictions ---------------- */
function Conflicts({ p }: { p: ReasoningPayload }) {
  if (!p.contradictions.length) return <Empty>No contradictions or unconfirmed claims were found.</Empty>;
  return (
    <div className="space-y-3">
      {p.contradictions.map((c) => (
        <div key={c.id} className="card p-4">
          <div className="flex flex-wrap items-center gap-2 mb-1">
            <Badge kind={c.kind === "conflict" ? "contradicted" : "unverified"}>
              {c.kind === "conflict" ? "Records disagree" : "Unconfirmed"}
            </Badge>
            <span className="mono text-xs">
              {c.id} · {c.rule_id}
            </span>
          </div>
          <p className="font-medium">{c.claim}</p>
          <p>{c.conflict}</p>
          <p className="mt-1">{c.resolution}</p>
          <p className="text-xs mt-1">
            Evidence <Refs ids={c.evidence_ids} />
          </p>
        </div>
      ))}
    </div>
  );
}

/* ---------------- Reviewer ---------------- */
function Reviewer({ p }: { p: ReasoningPayload }) {
  const r = p.review;
  return (
    <>
      <div className="card p-4 mb-4">
        <div className="flex flex-wrap items-center gap-3">
          <Badge kind={r.blocking ? "attention" : "verified"}>{r.verdict}</Badge>
          <span>{r.blocking} blocking</span>
          <span>{r.advisory} advisory</span>
          <span>
            {r.story_entries_checked - r.story_entries_failed} of {r.story_entries_checked} story entries re-verified
          </span>
        </div>
        <p className="text-xs mt-2">{r.independence}</p>
      </div>
      {r.challenges.length === 0 ? (
        <Empty>The reviewer raised no challenges.</Empty>
      ) : (
        <div className="space-y-3">
          {r.challenges.map((c) => (
            <div
              key={c.id}
              className={`card p-4 ${c.level === "blocking" ? "border-l-4 border-l-clay" : "border-l-4 border-l-sky"}`}
            >
              <div className="flex flex-wrap items-center gap-2 mb-1">
                <Badge kind={c.level === "blocking" ? "severe" : "neutral"}>
                  {c.level === "blocking" ? "Blocking" : "Advisory"}
                </Badge>
                <span className="mono text-xs">
                  {c.id} · {c.target} · {c.kind.replace(/_/g, " ")}
                </span>
              </div>
              <p>{c.challenge}</p>
              <p className="mt-1">
                <span className="font-medium">Recommendation:</span> {c.recommendation}
              </p>
            </div>
          ))}
        </div>
      )}
    </>
  );
}

/* ---------------- Claim check ---------------- */
const REVISION: Record<Claim["revision_status"], string> = {
  original: "Original wording",
  revision_requested: "Returned for revision",
  revised: "Revised",
  revision_insufficient: "Revised, still not supported",
};

function ClaimCard({ c, id, onRevised }: { c: Claim; id: string; onRevised: () => void }) {
  const r = c.result;
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  async function revise() {
    setBusy(true);
    setErr(null);
    try {
      await api.reviseClaim(id, c.id);
      onRevised();
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  }
  return (
    <motion.div
      className="card p-4"
      initial={{ opacity: 0, y: 4 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.16 }}
    >
      <div className="flex flex-wrap items-center gap-2 mb-1">
        <Badge kind={VERDICT_KIND[c.verdict]}>{c.verdict}</Badge>
        <Badge kind="neutral">{c.claim_type}</Badge>
        <span className="mono text-xs">{c.id}</span>
        <span className="text-xs">{REVISION[c.revision_status]}</span>
      </div>
      <p className="font-medium">“{c.text}”</p>
      {c.original_text && <p className="text-xs">Original: “{c.original_text}”</p>}
      {c.claim_type === "recommendation" && (
        <p className="text-xs mt-1">A recommendation is judged by the policy gate on the Response page, not by evidence.</p>
      )}
      <p className="mt-1">{r.explanation}</p>
      {r.parts.length > 1 && (
        <ul className="list-disc ml-5 mt-1">
          {r.parts.map((pt, i) => (
            <li key={i}>
              {pt.type.replace(/_/g, " ")}: {pt.verdict}. {pt.why}
            </li>
          ))}
        </ul>
      )}
      {r.missing.length > 0 && <p className="text-sm mt-1">Missing: {r.missing.join("; ")}.</p>}
      {r.suggested_correction && r.verdict !== "Supported" && (
        <p className="mt-2 border-l-2 border-blue pl-2">
          <span className="font-medium">Suggested wording:</span> {r.suggested_correction}
        </p>
      )}
      <p className="text-xs mt-1">
        Evidence <Refs ids={r.evidence_ids} />
      </p>
      {c.claim_type !== "recommendation" && ["Unsupported", "Overstated", "Contradicted"].includes(c.verdict) && (
        <div className="mt-2">
          <Btn disabled={busy} onClick={revise}>
            Apply suggested wording
          </Btn>
        </div>
      )}
      {err && <ErrorBox message={err} />}
    </motion.div>
  );
}

function ClaimCheck({ id, onChanged }: { id: string; onChanged: () => void }) {
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const claims = useLoad(() => api.claims(id), [id]);

  async function submit() {
    setBusy(true);
    setError(null);
    try {
      await api.postClaim(id, text.trim());
      setText("");
      claims.reload();
      onChanged();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <p className="mb-3">
        Type a statement you plan to put in a report. It is checked against recorded evidence only, with fixed rules.
      </p>
      <div className="card p-4 mb-4">
        <label htmlFor="claim">Statement to check</label>
        <textarea
          id="claim"
          rows={3}
          value={text}
          onChange={(e) => setText(e.target.value)}
          placeholder="The attacker stole the employee's credentials."
        />
        <div className="mt-3">
          <Btn variant="primary" disabled={busy || text.trim().length < 3} onClick={submit}>
            Check statement
          </Btn>
        </div>
      </div>
      {error && <ErrorBox message={error} />}
      {claims.data && claims.data.length === 0 && <Empty>No statements checked yet.</Empty>}
      <div className="space-y-3">
        {[...(claims.data ?? [])].reverse().map((c) => (
          <ClaimCard key={c.id} c={c} id={id} onRevised={() => { claims.reload(); onChanged(); }} />
        ))}
      </div>
    </>
  );
}

/* ---------------- Graph (with response actions) ---------------- */
function GraphTab({ id, version }: { id: string; version: number }) {
  const g = useLoad(() => api.graph(id), [id, version]);
  if (g.loading && !g.data) return <Loading />;
  if (g.error) return <ErrorBox message={g.error} />;
  return <EvidenceGraph nodes={g.data!.nodes} edges={g.data!.edges} />;
}

/* ---------------- Quality gate ---------------- */
const CHECK_KIND: Record<string, BadgeKind> = {
  pass: "verified",
  fail: "failed",
  attention: "attention",
  not_applicable: "neutral",
  not_assessed: "unverified",
};
const CHECK_LABEL: Record<string, string> = {
  pass: "Pass",
  fail: "Fail",
  attention: "Attention",
  not_applicable: "Not applicable",
  not_assessed: "Not assessed",
};

function Issue({ i, id, onChanged }: { i: QAIssue; id: string; onChanged: () => void }) {
  const [note, setNote] = useState("");
  const [by, setBy] = useState("analyst");
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const kind = i.level === "blocking" ? "severe" : i.level === "disclosed" ? "inferred" : "neutral";

  async function act(fn: () => Promise<unknown>) {
    setBusy(true);
    setErr(null);
    try {
      await fn();
      onChanged();
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className={`card p-3 border-l-4 ${i.level === "blocking" ? "border-l-clay" : "border-l-sky"}`}>
      <div className="flex flex-wrap items-center gap-2 mb-1">
        <Badge kind={kind}>{i.level === "disclosed" ? "Disclosed" : i.level === "blocking" ? "Blocking" : "Advisory"}</Badge>
        <span className="mono text-xs">
          {i.id} · {i.check.replace(/_/g, " ")} · {i.target}
        </span>
      </div>
      <p className="text-sm">{i.text}</p>
      {i.level === "blocking" && i.fix === "revise_claim" && (
        <div className="mt-2">
          <Btn disabled={busy} onClick={() => act(() => api.reviseClaim(id, i.target))}>
            Apply suggested wording
          </Btn>
          <span className="text-xs ml-2">Re-checks the claim and runs reasoning again.</span>
        </div>
      )}
      {i.level === "blocking" && i.fix === "acknowledge" && (
        <div className="mt-2">
          <button className="text-sm underline" aria-expanded={open} onClick={() => setOpen(!open)}>
            Disclose as a limitation
          </button>
          {open && (
            <div className="grid gap-2 md:grid-cols-2 mt-2">
              <div className="md:col-span-2">
                <label htmlFor={`ln-${i.id}`}>Why this stays open (at least 20 characters)</label>
                <textarea id={`ln-${i.id}`} rows={2} value={note} onChange={(e) => setNote(e.target.value)} />
              </div>
              <div>
                <label htmlFor={`lb-${i.id}`}>Recorded by</label>
                <input id={`lb-${i.id}`} value={by} onChange={(e) => setBy(e.target.value)} />
              </div>
              <div className="flex items-end">
                <Btn
                  variant="primary"
                  disabled={busy || note.trim().length < 20 || !by.trim()}
                  onClick={() =>
                    act(() => api.acknowledge(id, { target: i.target, kind: i.kind, note: note.trim(), actor: by.trim() }))
                  }
                >
                  Record limitation
                </Btn>
              </div>
            </div>
          )}
        </div>
      )}
      {i.level === "blocking" && i.fix === "fix" && (
        <p className="text-xs mt-1">This cannot be disclosed. The underlying record must be corrected.</p>
      )}
      {err && <ErrorBox message={err} />}
    </div>
  );
}

function QualityGate({ id, version, onChanged }: { id: string; version: number; onChanged: () => void }) {
  const qa = useLoad(() => api.review(id), [id, version]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function run() {
    setBusy(true);
    setError(null);
    try {
      await api.runReview(id);
      qa.reload();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }
  const refresh = () => {
    qa.reload();
    onChanged();
  };

  const latest: QARun | null = qa.data?.latest ?? null;
  return (
    <>
      <p className="mb-3">
        Eleven fixed checks decide whether this investigation is ready for a report. The reviewer's challenges feed in,
        but the pass or fail comes from the rules, not from free-text judgement. An issue is cleared by fixing the
        record or by disclosing it as a limitation. Some issues cannot be disclosed.
      </p>
      <div className="flex flex-wrap items-center gap-3 mb-4">
        <Btn variant="primary" disabled={busy} onClick={run}>
          {latest ? "Run quality review again" : "Run quality review"}
        </Btn>
        {qa.data?.stale && <Badge kind="attention">Out of date: reasoning changed since the last review.</Badge>}
      </div>
      {error && <ErrorBox message={error} />}
      {qa.loading && !qa.data && <Loading />}
      {!latest && qa.data && <Empty>No quality review has been run for this incident.</Empty>}
      {latest && (
        <>
          <div className="card p-4 mb-4">
            <div className="flex flex-wrap items-center gap-3">
              <Badge kind={latest.verdict === "Report ready" ? "verified" : "severe"}>{latest.verdict}</Badge>
              <span className="mono text-xs">
                Review {latest.run} · reasoning v{latest.reasoning_version} · {fmtTime(latest.created_at)}
              </span>
            </div>
            {latest.verdict === "Report ready" && latest.limitations.length > 0 && (
              <div className="mt-2 text-sm">
                <div className="font-medium">Limitations the report must state</div>
                <ul className="list-disc ml-5">
                  {latest.limitations.map((l, k) => (
                    <li key={k}>{l.text}</li>
                  ))}
                </ul>
              </div>
            )}
          </div>
          <TableWrap>
            <table>
              <thead>
                <tr><th>#</th><th>Check</th><th>Result</th><th>Detail</th></tr>
              </thead>
              <tbody>
                {latest.checks.map((c) => (
                  <tr key={c.id} className={c.result === "fail" ? "border-l-4 border-l-clay" : ""}>
                    <td className="mono">{c.id}</td>
                    <td className="font-medium">{c.name}</td>
                    <td><Badge kind={CHECK_KIND[c.result]}>{CHECK_LABEL[c.result]}</Badge></td>
                    <td>{c.detail}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
          <h3 className="font-serif text-lg mt-5 mb-2">Issues</h3>
          {latest.issues.length === 0 ? (
            <Empty>No issues were raised.</Empty>
          ) : (
            <div className="space-y-3">
              {[...latest.issues]
                .sort((a, b) => ["blocking", "disclosed", "advisory"].indexOf(a.level) - ["blocking", "disclosed", "advisory"].indexOf(b.level))
                .map((i) => (
                  <Issue key={i.id} i={i} id={id} onChanged={refresh} />
                ))}
            </div>
          )}
        </>
      )}
      {qa.data && qa.data.history.length > 0 && (
        <>
          <h3 className="font-serif text-lg mt-5 mb-2">Review history</h3>
          <TableWrap>
            <table>
              <thead>
                <tr><th>Review</th><th>Time</th><th>Reasoning</th><th>Verdict</th><th>Blocking issues</th></tr>
              </thead>
              <tbody>
                {qa.data.history.map((h) => (
                  <tr key={h.run}>
                    <td className="mono">{h.run}</td>
                    <td className="mono text-xs">{fmtTime(h.created_at)}</td>
                    <td className="mono">v{h.reasoning_version}</td>
                    <td>{h.verdict}</td>
                    <td>{h.blocking}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
        </>
      )}
    </>
  );
}

/* ---------------- Page ---------------- */
export default function Investigation() {
  const { id = "" } = useParams();
  const { user } = useAuth();
  const [tab, setTab] = useState<Tab>("assessment");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const run = useLoad(() => api.reasoning(id), [id]);

  async function runReasoning() {
    setBusy(true);
    setError(null);
    try {
      await api.reason(id);
      run.reload();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const data = run.data;
  const ready = data && data.version !== null ? data : null;

  return (
    <div>
      <CaseBand
        crumbs={<><Link to="/">Command Centre</Link> / <Link to={`/incidents/${id}`}>{id}</Link> / Investigation</>}
        tag={id}
        title="Investigation"
        actions={
          <Btn variant="primary" disabled={busy} onClick={runReasoning}>
            {ready ? "Run reasoning again" : "Run reasoning"}
          </Btn>
        }
        facts={[{ label: "Rule", value: "Every conclusion is built from stored findings and correlations by fixed rules." },
                { label: "Honesty", value: "Nothing is guessed, and nothing is called confirmed without a record that shows it." }]}
      />
      {error && <ErrorBox message={error} />}
      {run.loading && !data && <Loading />}
      {run.error && <ErrorBox message={run.error} />}
      {data && data.version === null && (
        <Empty>
          Reasoning has not run for this incident. Add evidence and run analysis on the{" "}
          <Link to={`/incidents/${id}`}>incident page</Link> first, then run reasoning.
        </Empty>
      )}
      {ready && (
        <>
          <div className="flex flex-wrap items-center gap-3 mb-4">
            <span className="mono">Version {ready.version}</span>
            <span className="mono text-xs">{fmtTime(ready.created_at)}</span>
            <span className="mono text-xs" title={ready.input_digest}>
              input {ready.input_digest.slice(0, 12)}…
            </span>
            {ready.stale && (
              <Badge kind="attention">Out of date: evidence changed since this run. Re-run analysis, then reasoning.</Badge>
            )}
          </div>
          <Tabs tabs={TABS} active={tab} onChange={setTab} group="investigation" />
          <TabPanel id={tab}>
            {tab === "assessment" && (
              <Section title="Risk assessment">
                {ready.payload.assessment ? (
                  <div className="space-y-5">
                    <BriefCard id={id} canRun={can(user, "analyst")} />
                    <ReviewerCard id={id} canRun={can(user, "analyst")} />
                    <AssessmentPanel a={ready.payload.assessment} />
                  </div>
                ) : (
                  <Empty>This reasoning run predates the risk assessment. Run reasoning again.</Empty>
                )}
              </Section>
            )}
            {tab === "story" && (
              <Section title="Attack story">
                <p className="mb-3">
                  Each entry is labelled Observed, Inferred, Unverified or Contradicted. Unverified entries are shown so
                  nothing is silently assumed.
                </p>
                <Story story={ready.payload.story} />
              </Section>
            )}
            {tab === "graph" && (
              <Section title="Evidence dependency graph">
                <GraphTab id={id} version={ready.version} />
              </Section>
            )}
            {tab === "arena" && (
              <Section title="Hypothesis arena">
                <Arena hyps={ready.payload.hypotheses} note={ready.payload.scoring.note} />
              </Section>
            )}
            {tab === "debt" && (
              <Section title="Evidence debt">
                <Debt items={ready.payload.evidence_debt} />
              </Section>
            )}
            {tab === "conflicts" && (
              <Section title="Contradictions">
                <Conflicts p={ready.payload} />
              </Section>
            )}
            {tab === "review" && (
              <Section title="Independent reviewer">
                <Reviewer p={ready.payload} />
              </Section>
            )}
            {tab === "qa" && (
              <Section title="Quality gate">
                <QualityGate id={id} version={ready.version} onChanged={run.reload} />
              </Section>
            )}
            {tab === "regulatory" && <RegulatoryPanel id={id} />}
            {tab === "claims" && (
              <Section title="Claim check">
                <ClaimCheck id={id} onChanged={run.reload} />
              </Section>
            )}
          </TabPanel>
        </>
      )}
    </div>
  );
}

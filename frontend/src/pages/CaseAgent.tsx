import { useState } from "react";
import { AgentStep, Service, api } from "../api";
import { Badge, BadgeKind, ErrorBox, Loading, TableWrap, fmtTime, useLoad } from "../ui";

const VERDICT: Record<string, { label: string; kind: BadgeKind }> = {
  accepted: { label: "Accepted", kind: "verified" },
  verified: { label: "Verified", kind: "verified" },
  rejected: { label: "Rejected by verifier", kind: "failed" },
  info: { label: "Note", kind: "neutral" },
};

const TOOL_LABEL: Record<string, string> = {
  get_case_overview: "Read the case",
  run_analysis: "Run analyzers",
  run_reasoning: "Run rule reasoning",
  list_findings: "Read findings",
  get_hypotheses: "Read hypotheses",
  get_evidence_gaps: "Read evidence gaps",
  get_observations: "Read observations",
  list_action_templates: "List allowed actions",
  propose_action: "Propose an action",
  finish_case: "Submit briefing",
};

function describe(s: AgentStep): string {
  if (s.kind === "thought") return String((s.output as { text?: string }).text ?? "");
  if (s.kind === "fallback") return s.reason;
  if (s.tool === "propose_action") {
    const i = s.input as { template?: string; target?: string; rationale?: string; cites?: string[] };
    const o = s.output as { tier?: number | null; auto_approved?: boolean };
    const who = s.verdict !== "accepted" || o.tier == null ? "" : o.auto_approved ? " Approved by policy (Tier 1)." : ` Tier ${o.tier}: waits for a named person.`;
    return `${i.template ?? "?"} on ${i.target ?? "?"}. ${i.rationale ?? ""} ${i.cites?.length ? `(cites ${i.cites.join(", ")})` : ""}${who}`;
  }
  const sum = (s.output as { summary?: string }).summary;
  if (sum) return sum;
  if (s.kind === "finish") { const o = s.output as { verified?: number; rejected?: number }; return `${o.verified ?? 0} claim(s) verified, ${o.rejected ?? 0} rejected.`; }
  return s.reason;
}

function StepRow({ s }: { s: AgentStep }) {
  const v = VERDICT[s.verdict] ?? VERDICT.info;
  const who = s.kind === "thought" ? "Agent says" : s.kind === "fallback" ? "Fallback" : TOOL_LABEL[s.tool ?? ""] ?? s.tool ?? s.kind;
  return (
    <li className={`card p-3 ${s.verdict === "rejected" ? "border-l-4 border-l-clay" : ""}`}>
      <div className="flex flex-wrap items-center gap-2">
        <span className="mono text-xs">#{s.seq}</span>
        <b className="text-sm">{who}</b>
        <Badge kind={v.kind}>{v.label}</Badge>
        <span className="mono text-xs ml-auto">{fmtTime(s.ts)}</span>
      </div>
      <p className="text-sm mt-1 break-words">{describe(s)}</p>
      {s.verdict === "rejected" && s.reason && (
        <p className="text-sm mt-1"><b>Why it was refused:</b> {s.reason}</p>
      )}
    </li>
  );
}

export default function CaseAgent({ s }: { s: Service }) {
  const v = useLoad(() => api.serviceAgent(s.id), [s.id, s.updated_at, s.events.length]);
  const [all, setAll] = useState(false);
  if (v.loading && !v.data) return <Loading />;
  if (v.error) return <ErrorBox message={v.error} />;
  if (!v.data) return null;
  const { status, run, touches } = v.data;
  const steps = run ? (all ? run.steps : run.steps.filter((x) => x.kind !== "tool" || x.tool === "propose_action" || x.tool === "finish_case" || x.verdict === "rejected")) : [];
  return (
    <div className="space-y-3">
      <div className="card p-4">
        <div className="flex flex-wrap items-center gap-2">
          <b>Case agent</b>
          <Badge kind={run ? (run.mode.startsWith("llm") ? "verified" : run.mode.includes("fallback") ? "attention" : "neutral") : status.mode === "llm" ? "verified" : "neutral"}>
            {run
              ? run.mode === "llm" ? `Language model: ${run.model}`
                : run.mode === "llm (replay)" ? `Replayed recording: ${run.model}`
                : run.mode.includes("fallback") ? "Rule planner (the model failed)" : "Rule planner (no model)"
              : status.mode === "llm" ? `Language model: ${status.provider ?? ""} ${status.model ?? ""}` : "Rule planner (no model)"}
          </Badge>
          {status.daily_budget ? <span className="text-xs">Model requests today: {status.requests_today ?? 0} of {status.daily_budget}</span> : null}
        </div>
        <p className="text-sm mt-1">{status.note}</p>
        <p className="text-sm mt-1">
          The agent investigates with the same tools in either mode. It cannot approve, run or undo anything, and it cannot name a target
          that is not in the evidence. Every claim and every proposal below was checked by a verifier that calls no model.
        </p>
      </div>

      <div className="card p-4">
        <div className="flex flex-wrap items-center gap-2">
          <b>Human effort on this case</b>
          <Badge kind={v.data.autonomy_mode === "tiered" ? "verified" : "neutral"}>{v.data.autonomy_mode === "tiered" ? "Tiered autonomy" : "Manual: a person decides every action"}</Badge>
        </div>
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4 mt-2">
          <div><div className="text-2xl font-semibold">{touches.human_touches}</div><div className="text-sm">human decision(s){touches.customer_waivers ? ` (incl. ${touches.customer_waivers} customer waiver)` : ""}</div></div>
          <div><div className="text-2xl font-semibold">{touches.automatic_approvals}</div><div className="text-sm">approved by policy</div></div>
          <div><div className="text-2xl font-semibold">{touches.manual_baseline}</div><div className="text-sm">needed with no autonomy</div></div>
          <div><div className="text-2xl font-semibold">{touches.automation_rate == null ? "–" : `${Math.round(touches.automation_rate * 100)}%`}</div><div className="text-sm">of action decisions automatic</div></div>
        </div>
        <p className="text-xs mt-2">Only low-risk, reversible actions backed by a high-severity finding and a strongly supported explanation can be approved by policy. Medium and high-risk actions always wait for a named person.</p>
      </div>

      {!run && <p className="text-sm">The agent has not run yet. It runs when the service reaches the response-planning task (T-10).</p>}

      {run && (
        <>
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <div className="card p-3"><div className="text-2xl font-semibold">{run.stats.tool_calls}</div><div className="text-sm">tool calls</div></div>
            <div className="card p-3"><div className="text-2xl font-semibold">{run.stats.claims_verified}<span className="text-base"> / {run.stats.claims_verified + run.stats.claims_rejected}</span></div><div className="text-sm">claims verified</div></div>
            <div className="card p-3"><div className="text-2xl font-semibold">{run.stats.proposals_accepted}<span className="text-base"> / {run.stats.proposals_accepted + run.stats.proposals_rejected}</span></div><div className="text-sm">proposals passed the verifier</div></div>
            <div className="card p-3"><div className="text-2xl font-semibold">{run.stats.rejected}</div><div className="text-sm">steps refused</div></div>
          </div>

          {run.note && <div className="border-l-4 border-l-clay bg-clay-tint p-2 text-sm"><b>Note:</b> {run.note}</div>}

          <div className="card p-4">
            <h3 className="font-medium">Briefing</h3>
            <p className="text-sm mt-1">{run.result.headline}</p>
            {run.result.headline_note && <p className="text-xs mt-1">{run.result.headline_note}</p>}
            <TableWrap>
              <table>
                <thead><tr><th>Claim</th><th>Cites</th><th>Verifier</th></tr></thead>
                <tbody>
                  {run.result.claims.map((c) => (
                    <tr key={c.index}>
                      <td>{c.text}{c.reasons.length > 0 && <div className="text-xs mt-1"><b>Refused:</b> {c.reasons.join("; ")}</div>}</td>
                      <td className="mono text-xs">{c.cites.join(", ") || "none"}</td>
                      <td><Badge kind={c.verdict === "verified" ? "verified" : "failed"}>{c.verdict === "verified" ? "Verified" : "Rejected"}</Badge></td>
                    </tr>
                  ))}
                  {run.result.claims.length === 0 && <tr><td colSpan={3}>No claims were submitted.</td></tr>}
                </tbody>
              </table>
            </TableWrap>
          </div>

          <div>
            <div className="flex flex-wrap items-center gap-3 mb-2">
              <h3 className="font-medium">What the agent did</h3>
              <button className="underline text-blue text-sm" onClick={() => setAll(!all)} aria-pressed={all}>
                {all ? "Show key steps only" : `Show every step (${run.steps.length})`}
              </button>
            </div>
            <ol className="space-y-2">{steps.map((x) => <StepRow key={x.seq} s={x} />)}</ol>
          </div>

          <p className="text-xs mono break-all">Run {run.id}. Trace SHA-256 {run.stats.trace_sha256} (also written to the audit chain).</p>
        </>
      )}
    </div>
  );
}

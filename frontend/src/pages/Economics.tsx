import { api } from "../api";
import { Badge, ErrorBox, Loading, PageHead, Section, TableWrap, useLoad } from "../ui";

const usd = (v: number | null | undefined, d = 2) => (v == null ? "n/a" : `$${v.toFixed(d)}`);
const dur = (s: number | null) => (s == null ? "n/a" : s < 90 ? `${Math.round(s)} sec` : s < 5400 ? `${Math.round(s / 60)} min` : `${(s / 3600).toFixed(1)} h`);

export default function Economics() {
  const q = useLoad(api.economics, []);
  if (q.loading) return <Loading />;
  if (q.error || !q.data) return <ErrorBox message={q.error || "Unavailable"} />;
  const e = q.data, c = e.cost_per_case, m = e.measured, a = e.assumptions;
  return (
    <>
      <PageHead kicker="Economics" title="What a case costs" sub="Measured numbers come from this workspace's records. Assumptions are labelled and editable." />
      <Section title="Per case">
        <TableWrap>
          <table>
            <thead><tr><th>Item</th><th>Value</th><th>Basis</th></tr></thead>
            <tbody>
              <tr><td>Model cost on a free tier</td><td>{usd(c.model_cash_cost_free_tier_usd)}</td><td><Badge kind="verified">measured</Badge> no cash is paid on a free provider tier</td></tr>
              <tr><td>Model cost at paid prices</td><td>{usd(c.model_cost_at_paid_prices_usd, 4)}</td><td><Badge kind="attention">estimate</Badge> recorded tokens × assumed ${String(a.paid_input_usd_per_mtok)}/${String(a.paid_output_usd_per_mtok)} per million in/out</td></tr>
              <tr><td>Human time</td><td>{c.human_time_minutes} min ({usd(c.human_time_usd)})</td><td><Badge kind="attention">estimate</Badge> measured touches × {String(a.minutes_per_human_decision)} min at ${String(a.analyst_usd_per_hour)}/h</td></tr>
              <tr><td>Our total per case</td><td>{usd(c.total_usd_paid_prices)}</td><td>paid-price model cost plus human time</td></tr>
              <tr><td>Doing it by hand</td><td>{usd(c.manual_firm_usd)}</td><td><Badge kind="attention">assumption</Badge> {String(a.manual_minutes_per_case)} min per case</td></tr>
              <tr><td>Saving</td><td>{c.saving_pct == null ? "n/a" : `${c.saving_pct}%`}</td><td>derived from the rows above</td></tr>
            </tbody>
          </table>
        </TableWrap>
      </Section>
      <Section title="Side by side with an analyst working by hand">
        {(() => {
          const hand = Number(a.manual_minutes_per_case), firm = c.human_time_minutes;
          const bar = (label: string, min: number, kind: string, note: string) => (
            <div className="mb-3">
              <div className="flex justify-between text-sm"><span>{label} <Badge kind={kind as "attention" | "verified"}>{kind === "attention" ? "assumption" : "measured touches"}</Badge></span><b>{min} min</b></div>
              <div className="h-4 bg-mist rounded"><div className={`h-4 rounded ${kind === "attention" ? "bg-clay" : "bg-blue"}`} style={{ width: `${Math.max(2, Math.min(100, (min / hand) * 100))}%` }} /></div>
              <p className="text-xs mt-1">{note}</p>
            </div>
          );
          return (
            <div className="card p-4 max-w-[760px]">
              {bar("Analyst by hand", hand, "attention", "Read the email and headers, check every indicator, correlate logs, write the report, decide and apply the fix, then check it. The time is an assumption you can change.")}
              {bar("This firm: person time per case", firm, "verified", "Only the decisions a person has to make: approving or rejecting a step, or a customer waiving evidence. The agents do the rest. Cases still waiting for a decision have not used their person time yet, so this figure rises as they are decided.")}
              <p className="text-sm">One person's time per case drops from {hand} to {firm} minutes in this workspace. Who does the rest of the work, and how it was checked, is in the case agent trace and the evaluation page.</p>
            </div>
          );
        })()}
      </Section>
      <Section title="Speed and throughput">
        <p>Median time to report: <b>{dur(e.speed.median_time_to_report_s)}</b> measured, against an assumed manual {dur(e.speed.manual_baseline_s)}.</p>
        <p>Cases one person can supervise per day: <b>{e.throughput.cases_per_person_per_day ?? "n/a"}</b> versus {e.throughput.manual_cases_per_person_per_day} by hand
          {e.throughput.multiple ? ` (${e.throughput.multiple}× more)` : ""}.</p>
      </Section>
      <Section title="Measured so far">
        <p className="text-sm">{m.cases} cases, {m.agent_runs} agent runs ({m.runs_with_model} with a model), {m.model_calls} model calls, {m.input_tokens.toLocaleString()} input and {m.output_tokens.toLocaleString()} output tokens. Human touches per case: {m.human_touches_per_case ?? "n/a"} (manual: {m.manual_touches_per_case ?? "n/a"}).</p>
        <p className="text-sm">{String(a.note)}</p>
      </Section>
      {e.price_list && (
        <Section title="Illustrative price list">
          <TableWrap>
            <table>
              <thead><tr><th>Service</th><th>Price ({e.currency})</th><th>Includes</th><th>Per extra item</th><th>Turnaround</th></tr></thead>
              <tbody>
                {Object.entries(e.price_list).map(([k, p]) => (
                  <tr key={k}><td>{k === "signin" ? "Sign-in investigation" : k === "file_triage" ? "Script / file triage" : "Phishing investigation"}</td><td>{p.base}</td>
                    <td>{p.includes_items} items</td><td>{p.per_extra_item}</td><td>{p.turnaround}</td></tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
          <p className="text-xs mt-2">{e.price_note}</p>
        </Section>
      )}
    </>
  );
}

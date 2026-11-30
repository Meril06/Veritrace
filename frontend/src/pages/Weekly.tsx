import { Link, useParams, useSearchParams } from "react-router-dom";
import { ServiceStatus, api } from "../api";
import { STATUS_KIND, STATUS_LABEL } from "./ServiceDetail";
import { Badge, Empty, ErrorBox, Loading, PageHead, Section, Stat, TableWrap, useLoad } from "../ui";
import { Btn } from "../motion";

const dur = (s: number | null) => (s == null ? "n/a" : s < 60 ? "under a minute" : s < 90 ? `${Math.round(s)} sec` : s < 5400 ? `${Math.round(s / 60)} min` : `${(s / 3600).toFixed(1)} h`);

/** Staff open /weekly/:customer; a customer signed in as a client opens /weekly (their own name is taken from the sign-in). */
export default function Weekly({ portal = false }: { portal?: boolean }) {
  const { customer } = useParams();
  const [sp, setSp] = useSearchParams();
  const days = Number(sp.get("days") || 7);
  const preview = sp.get("customer") || undefined;
  const q = useLoad(() => (portal ? api.portalWeekly(preview, days) : api.weekly(customer || "", days)), [portal, customer, days, preview]);
  if (q.loading) return <Loading />;
  if (q.error || !q.data) return <ErrorBox message={q.error || "Unavailable"} />;
  const w = q.data, t = w.totals;
  return (
    <>
      <PageHead kicker="Report" title={`${w.customer}: last ${w.days} days`} sub="What came in, what was closed, what we changed and what we could not do."
        action={<div className="flex gap-2 print:hidden">
          <select aria-label="Period" value={days} onChange={(e) => setSp(preview ? { days: e.target.value, customer: preview } : { days: e.target.value })} className="!w-auto">
            <option value={7}>7 days</option><option value={30}>30 days</option>
          </select>
          <Btn variant="secondary" onClick={() => window.print()}>Print or save as PDF</Btn>
        </div>} />
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 mb-5">
        <Stat tone="blue" value={t.opened} label="Cases opened" note={`${t.closed} closed`} />
        <Stat tone="sky" value={t.protective_steps_applied} label="Protective steps applied" note={`${t.protective_steps_in_review} in review`} />
        <Stat tone="clay" value={t.waiting_on_you + t.fixes_in_review} label="Waiting on a person" note={`${t.waiting_on_you} on you, ${t.fixes_in_review} on our approvers`} />
        <Stat tone="mist" value={dur(t.median_report_s)} label="Median time to report" note="From request to report" />
      </div>
      <p className="text-sm mb-4">Every claim in these reports was checked against the evidence: {t.claims_verified} verified, {t.agent_claims_or_proposals_refused} refused by the checker.</p>
      {w.needs_from_you.length > 0 && (
        <Section title="What we need from you">
          <ul className="list-disc pl-5">{w.needs_from_you.map((n) => <li key={n.service_id}><b>{n.service_id}</b>: {n.ask}</li>)}</ul>
        </Section>
      )}
      <Section title="Cases">
        {w.cases.length === 0 ? <Empty>No cases in this period.</Empty> : (
          <TableWrap>
            <table>
              <thead><tr><th>Case</th><th>Service</th><th>Status</th><th>What we found</th><th>Steps applied</th><th>Report</th></tr></thead>
              <tbody>
                {w.cases.map((c) => (
                  <tr key={c.service_id}>
                    <td className="mono">{portal ? c.service_id : <Link to={`/services/${c.service_id}`}>{c.service_id}</Link>}</td>
                    <td>{c.service}</td>
                    <td><Badge kind={STATUS_KIND[c.status as ServiceStatus] ?? "neutral"}>{STATUS_LABEL[c.status as ServiceStatus] ?? c.status}</Badge></td>
                    <td>{c.headline || "Still being worked"}</td>
                    <td>{c.steps_applied}{c.steps_in_review ? ` (+${c.steps_in_review} in review)` : ""}</td>
                    <td>{c.report_ready ? `Ready after ${dur(c.report_after_s)}` : "Not yet"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
        )}
      </Section>
      <Section title="What we did not know">
        {w.limits.length === 0 ? <Empty>Nothing was disclosed as missing in this period.</Empty> : (
          <ul className="list-disc pl-5">{w.limits.map((l, i) => <li key={i}><b>{l.service_id}</b>: {l.text}</li>)}</ul>
        )}
      </Section>
      <p className="text-sm">{w.note}</p>
    </>
  );
}

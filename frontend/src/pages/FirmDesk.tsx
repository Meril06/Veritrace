import { Link } from "react-router-dom";
import { api } from "../api";
import { Badge, Empty, ErrorBox, Loading, PageHead, Section, TableWrap, fmtTime, useLoad } from "../ui";

const dur = (s: number | null) => (s == null ? "n/a" : s < 90 ? `${Math.round(s)} sec` : s < 5400 ? `${Math.round(s / 60)} min` : `${(s / 3600).toFixed(1)} h`);
const PK = { high: "failed", medium: "attention", low: "neutral" } as const;

export default function FirmDesk() {
  const esc = useLoad(() => api.escalations(), []);
  const cl = useLoad(() => api.firmClients(), []);
  const sla = useLoad(() => api.firmSla(), []);
  return (
    <>
      <PageHead kicker="Firm desk" title="What needs a person" sub="Everything else the agents handle. These are the cases where judgment is needed." />
      <Section title="Escalation queue">
        {esc.loading ? <Loading /> : esc.error ? <ErrorBox message={esc.error} /> : !esc.data?.length ? <Empty>Nothing needs a person right now.</Empty> : (
          <TableWrap>
            <table>
              <thead><tr><th>Priority</th><th>Case</th><th>Customer</th><th>Why a person</th><th>Age</th><th>SLA</th></tr></thead>
              <tbody>
                {esc.data.map((e) => (
                  <tr key={e.service_id}>
                    <td><Badge kind={PK[e.priority]}>{e.priority}</Badge></td>
                    <td><Link to={`/services/${e.service_id}`}>{e.service_id}</Link><div className="text-xs">{e.service_name}</div></td>
                    <td>{e.customer}</td>
                    <td>
                      <ul className="list-none p-0 m-0">{e.reasons.map((r) => <li key={r.code}>{r.text}</li>)}</ul>
                      {e.pending_actions.map((a) => <div key={a.id} className="text-xs">{a.template} → {a.target} ({a.risk}): {a.why_a_person}</div>)}
                    </td>
                    <td>{dur(e.age_s)}</td>
                    <td>{e.sla_state}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
        )}
      </Section>
      <Section title="Service levels">
        {sla.loading ? <Loading /> : sla.error || !sla.data ? <ErrorBox message={sla.error || "Unavailable"} /> : (
          <p className="text-sm">
            Targets: first response {dur(sla.data.targets.first_response_s)}, report {dur(sla.data.targets.report_s)}. Median first response {dur(sla.data.median_first_response_s)}, median report {dur(sla.data.median_report_s)}.
            {" "}First response met on {sla.data.first_response_met} of {sla.data.first_response_total}.
            {" "}{Object.entries(sla.data.states).map(([k, v]) => `${k.replace("_", " ")}: ${v}`).join(" · ")}
          </p>
        )}
      </Section>
      <Section title="Clients">
        {cl.loading ? <Loading /> : cl.error ? <ErrorBox message={cl.error} /> : !cl.data?.length ? <Empty>No clients yet.</Empty> : (
          <TableWrap>
            <table>
              <thead><tr><th>Customer</th><th>Cases</th><th>Open</th><th>Waiting on customer</th><th>Escalations</th><th>Median time</th><th>Human touches/case</th><th>SLA breaches</th><th>Last activity</th><th></th></tr></thead>
              <tbody>
                {cl.data.map((c) => (
                  <tr key={c.customer}>
                    <td>{c.customer}</td><td>{c.cases}</td><td>{c.open}</td><td>{c.waiting_on_customer}</td><td>{c.escalations}</td>
                    <td>{dur(c.median_firm_time_s)}</td><td>{c.human_touches_per_case}</td><td>{c.sla_breached}</td><td>{fmtTime(c.last_activity)}</td>
                    <td><Link to={`/portal?customer=${encodeURIComponent(c.customer)}`}>View as client</Link> · <Link to={`/weekly/${encodeURIComponent(c.customer)}`}>Weekly report</Link></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
        )}
      </Section>
    </>
  );
}

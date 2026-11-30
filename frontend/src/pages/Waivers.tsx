import { Link } from "react-router-dom";
import { api } from "../api";
import { Empty, ErrorBox, Loading, PageHead, Section, TableWrap, fmtTime, useLoad } from "../ui";

export default function Waivers() {
  const q = useLoad(api.waivers, []);
  if (q.loading) return <Loading />;
  if (q.error || !q.data) return <ErrorBox message={q.error || "Unavailable"} />;
  const by: Record<string, typeof q.data> = {};
  q.data.forEach((w) => { (by[w.customer] ||= []).push(w); });
  return (
    <>
      <PageHead kicker="Disclosure" title="Evidence customers chose not to send" sub="Every case that went ahead without requested evidence, who decided, why, and what the firm disclosed because of it." />
      {q.data.length === 0 ? <Empty>No case has continued without evidence.</Empty> : Object.entries(by).map(([customer, rows]) => (
        <Section key={customer} title={`${customer} (${rows.length})`}>
          <TableWrap>
            <table>
              <thead><tr><th>Case</th><th>Decided by</th><th>When</th><th>Reason given</th><th>What we disclosed</th></tr></thead>
              <tbody>
                {rows.map((w) => (
                  <tr key={w.service_id}>
                    <td className="mono"><Link to={`/services/${w.service_id}`}>{w.service_id}</Link></td>
                    <td>{w.waived_by}</td><td className="mono">{fmtTime(w.waived_at)}</td><td>{w.reason}</td>
                    <td><ul className="list-disc pl-4">{w.disclosed.map((d, i) => <li key={i}>{d}</li>)}</ul></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
        </Section>
      ))}
    </>
  );
}

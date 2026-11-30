import { useState } from "react";
import { Link } from "react-router-dom";
import { DayResult, ServiceStatus, api } from "../api";
import { STATUS_KIND, STATUS_LABEL } from "./ServiceDetail";
import { Badge, ErrorBox, PageHead, Section, Stat, TableWrap } from "../ui";
import { Btn } from "../motion";

const LANE = { agents: "Closed by agents", person: "Needs a person", customer: "Waiting on the customer" } as const;

export default function FirmDay() {
  const [res, setRes] = useState<DayResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  async function run() {
    setBusy(true); setErr(null);
    try { setRes(await api.simulateDay()); } catch (x) { setErr((x as Error).message); } finally { setBusy(false); }
  }
  return (
    <>
      <PageHead kicker="Firm in a day" title="Twenty customers, one click"
        sub="Sends twenty synthetic requests through the real pipeline: intake, analysis, the case agent, the verifier and the policy gate. Nothing is approved for you."
        action={<Btn variant="primary" onClick={() => void run()} disabled={busy}>{busy ? "Running the day" : res ? "Run another day" : "Run the day"}</Btn>} />
      {err && <ErrorBox message={err} />}
      {!res && !busy && (
        <p className="text-sm max-w-[640px]">The requests belong to six synthetic customers and mix phishing emails, sign-in logs, scripts, harmless mail and mail that tries to
          give the agent orders. They are added to this workspace, so afterwards the <Link to="/desk">Firm desk</Link> shows only what needs a person.</p>
      )}
      {res && (
        <>
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 mb-5">
            <Stat tone="blue" value={res.lanes.agents} label="Closed by agents" note="No person needed" />
            <Stat tone="clay" value={res.lanes.person} label="Need a person" note={`${res.decisions_for_people} protective step(s) to decide`} />
            <Stat tone="sky" value={res.lanes.customer} label="Waiting on the customer" note="More evidence requested" />
            <Stat tone="mist" value={`${res.seconds}s`} label="Wall-clock time" note={`${res.requests} requests`} />
          </div>
          <p className="text-sm mb-1">
            A person would spend about <b>{res.person_minutes} minutes</b> on the {res.lanes.person} cases that need a decision. Working all {res.requests} by hand
            would take about <b>{res.manual_hours} hours</b> at the assumed 90 minutes a case (an assumption, see <Link to="/economics">Economics</Link>).
          </p>
          <p className="text-sm mb-4">
            Right call on {res.right_call} of {res.judged} finished cases: the firm proposed protective steps exactly when the synthetic case was built to need them.
            The misses are listed below, not hidden.
          </p>
          <Section title="Every request">
            <TableWrap>
              <table>
                <thead><tr><th>Case</th><th>Customer</th><th>Request</th><th>Where it stands</th><th>Outcome</th><th>Call</th></tr></thead>
                <tbody>
                  {res.rows.map((r) => (
                    <tr key={r.service_id}>
                      <td className="mono"><Link to={`/services/${r.service_id}`}>{r.service_id}</Link></td>
                      <td>{r.customer}</td>
                      <td>{r.title}</td>
                      <td><Badge kind={r.lane === "agents" ? "verified" : r.lane === "person" ? "attention" : "neutral"}>{LANE[r.lane]}</Badge></td>
                      <td><Badge kind={STATUS_KIND[r.status as ServiceStatus] ?? "neutral"}>{STATUS_LABEL[r.status as ServiceStatus] ?? r.status}</Badge></td>
                      <td>{r.right_call === null ? "pending" : r.right_call ? "Right" : <Badge kind="failed">Missed: {r.should_act ? "no step proposed" : "step proposed for a benign case"}</Badge>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </TableWrap>
          </Section>
          <p className="text-sm">{res.note}</p>
        </>
      )}
    </>
  );
}

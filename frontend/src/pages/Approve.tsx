import { useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import { useAuth } from "../auth";
import { Badge, Empty, ErrorBox, Loading, PageHead, useLoad } from "../ui";
import { Btn } from "../motion";

type Pending = { service_id: string; incident_id: string; customer: string; service_name: string; headline: string;
  id: string; template: string; target: string; risk: string; why: string };

/** One screen for the person who decides. Large buttons, one decision per card, works at phone width. */
export default function Approve() {
  const { user, authEnabled } = useAuth();
  const q = useLoad(api.escalations, []);
  const [typed, setTyped] = useState("");
  const [done, setDone] = useState<Record<string, string>>({});
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const who = authEnabled && user ? user.username : typed;
  const items: Pending[] = (q.data ?? []).flatMap((e) => e.pending_actions.map((a) => ({
    service_id: e.service_id, incident_id: e.incident_id, customer: e.customer, service_name: e.service_name, headline: e.agent_headline,
    id: a.id, template: a.template, target: a.target, risk: a.risk, why: a.why_a_person })));

  async function decide(p: Pending, step: "approve" | "reject") {
    setBusy(p.id); setErr(null);
    try {
      await api.actionStep(p.incident_id, p.id, step, { approver: who, note: "Decided on the approver page." });
      let label = step === "reject" ? "Rejected" : "Approved";
      if (step === "approve") {
        await api.actionStep(p.incident_id, p.id, "execute");
        await api.actionStep(p.incident_id, p.id, "verify");
        label = "Approved, run in the sandbox and checked";
      }
      setDone((d) => ({ ...d, [p.id]: label }));
    } catch (e) { setErr((e as Error).message); setDone((d) => d); }
    finally { setBusy(null); q.reload(); }
  }

  return (
    <>
      <PageHead kicker="Approver" title="Decisions waiting for you" sub="Approve runs the step in the sandbox and checks the result. Reject records your reason. Everything is written to the audit chain under your name." />
      {!authEnabled && (
        <div className="max-w-[420px] mb-4">
          <label htmlFor="ap">Your name</label>
          <input id="ap" value={typed} onChange={(e) => setTyped(e.target.value)} placeholder="For example priya.approver" />
        </div>
      )}
      {err && <ErrorBox message={err} />}
      {q.loading && !q.data ? <Loading /> : items.length === 0 && Object.keys(done).length === 0 ? <Empty>Nothing is waiting for a decision.</Empty> : (
        <ul className="list-none p-0 grid gap-3 max-w-[720px]">
          {items.map((p) => (
            <li key={p.id} className="card p-4">
              <div className="flex flex-wrap items-center gap-2 justify-between">
                <span className="font-medium">{p.customer} · {p.service_name}</span>
                <Badge kind={p.risk === "high" ? "severe" : p.risk === "medium" ? "attention" : "neutral"}>{p.risk} risk</Badge>
              </div>
              <p className="mono my-2 text-[15px]">{p.template} → {p.target}</p>
              {p.headline && <p className="text-sm">{p.headline}</p>}
              <p className="text-sm opacity-80">{p.why}</p>
              <div className="grid grid-cols-2 gap-3 mt-3">
                <Btn variant="primary" className="!py-3" disabled={!who.trim() || busy === p.id} onClick={() => void decide(p, "approve")}>Approve</Btn>
                <Btn variant="secondary" className="!py-3" disabled={!who.trim() || busy === p.id} onClick={() => void decide(p, "reject")}>Reject</Btn>
              </div>
              <p className="text-xs mt-2"><Link to={`/services/${p.service_id}`}>Open the whole case</Link></p>
            </li>
          ))}
          {Object.entries(done).map(([id, label]) => <li key={id} className="card p-3 text-sm"><b>{id}</b>: {label}</li>)}
        </ul>
      )}
    </>
  );
}

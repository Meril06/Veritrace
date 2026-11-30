import { FormEvent, useState } from "react";
import { Link } from "react-router-dom";
import { IntakeRequest, api } from "../api";
import { useAuth, can } from "../auth";
import { Btn } from "../motion";
import { Badge, Empty, ErrorBox, Hero, Loading, Section, TableWrap, useLoad, fmtTime } from "../ui";

function Row({ r, onDone, canAct }: { r: IntakeRequest; onDone: () => void; canAct: boolean }) {
  const [type, setType] = useState(r.kind === "script" ? "file_triage" : r.kind === "phishing" || r.kind === "signin" ? r.kind : "phishing");
  const [reason, setReason] = useState("");
  const [declining, setDeclining] = useState(false);
  const [err, setErr] = useState("");
  const run = (p: Promise<unknown>) => p.then(onDone).catch((e) => setErr(String(e.message ?? e)));
  return (
    <tr>
      <td className="mono">{r.id}</td>
      <td className="text-xs">{fmtTime(r.ts)}</td>
      <td><div>{r.name}</div><div className="text-xs">{r.contact}</div><div className="text-xs">{r.link_label}</div></td>
      <td className="text-sm" style={{ maxWidth: 360, whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>{r.message}<div className="text-xs">They chose: {r.kind}</div>{r.incident_id && <div className="text-xs"><Link to={`/incidents/${r.incident_id}`}>Open {r.incident_id}</Link></div>}</td>
      <td>
        {r.status === "received" ? (canAct ? (
          <div className="space-y-1">
            <label htmlFor={`t-${r.id}`} className="sr-only">Service for {r.id}</label>
            <select id={`t-${r.id}`} value={type} onChange={(e) => setType(e.target.value)}>
              <option value="phishing">Phishing investigation</option><option value="signin">Sign-in investigation</option><option value="file_triage">Script / file triage</option>
            </select>
            <div className="flex gap-2">
              <Btn variant="primary" onClick={() => run(api.acceptIntake(r.id, type))}>Accept</Btn>
              <Btn variant="secondary" onClick={() => setDeclining((d) => !d)} aria-expanded={declining}>Decline</Btn>
            </div>
            {declining && (
              <form onSubmit={(e: FormEvent) => { e.preventDefault(); run(api.declineIntake(r.id, reason)); }} className="space-y-1">
                <label htmlFor={`d-${r.id}`} className="sr-only">Reason</label>
                <input id={`d-${r.id}`} required minLength={5} maxLength={500} placeholder="Reason" value={reason} onChange={(e) => setReason(e.target.value)} />
                <Btn variant="secondary" type="submit">Confirm decline</Btn>
              </form>
            )}
            {err && <div className="text-xs text-clay" role="alert">{err}</div>}
          </div>) : <Badge kind="unverified">Waiting</Badge>)
          : r.status === "accepted" ? <span><Badge kind="verified">Accepted</Badge> {r.service_id && <Link to={`/services/${r.service_id}`}>{r.service_id}</Link>}</span>
          : <Badge kind="failed">Declined</Badge>}
      </td>
    </tr>
  );
}

function Links() {
  const l = useLoad(() => api.intakeLinks(), []);
  const [label, setLabel] = useState("");
  const [kind, setKind] = useState("intake");
  const [fresh, setFresh] = useState<{ token: string; label: string; kind: string } | null>(null);
  const [err, setErr] = useState("");
  const make = (e: FormEvent) => {
    e.preventDefault(); setErr("");
    api.newIntakeLink(label.trim(), kind).then((r) => { setFresh(r); setLabel(""); l.reload(); }).catch((x) => setErr(String(x.message ?? x)));
  };
  const url = fresh ? (fresh.kind === "feed" ? `${window.location.origin}/api/public/feed/${fresh.token}` : `${window.location.origin}/intake/${fresh.token}`) : "";
  const curl = fresh?.kind === "feed"
    ? `curl -X POST '${url}' -H 'Content-Type: application/json' -d '{"records":[{"timestamp":"2026-11-22T09:10:00Z","user":"user-1","src_ip":"192.0.2.9","country":"IN","device":"laptop-1","outcome":"success","mfa":"passed"}]}'`
    : "";
  return (
    <Section title="Customer links">
      <form onSubmit={make} className="flex flex-wrap items-end gap-2">
        <div className="flex-1 min-w-[200px]"><label htmlFor="ll">Name for a new link (shown to the customer)</label>
          <input id="ll" required maxLength={80} value={label} onChange={(e) => setLabel(e.target.value)} /></div>
        <div><label htmlFor="lk">Type</label>
          <select id="lk" value={kind} onChange={(e) => setKind(e.target.value)}>
            <option value="intake">Customer request form</option><option value="feed">Sign-in data feed (for a system, not a person)</option></select></div>
        <Btn variant="primary" type="submit">Create link</Btn>
      </form>
      {err && <p className="text-sm text-clay" role="alert">{err}</p>}
      {fresh && (
        <div className="card p-3 mt-3 border-l-4 border-l-clay" aria-live="polite">
          <p className="text-sm">Copy this now. It is shown once and cannot be looked up later.</p>
          <input readOnly value={url} onFocus={(e) => e.currentTarget.select()} aria-label="Customer intake link" className="font-mono text-xs" />
          {curl && <><p className="text-xs mt-2">Test it from a terminal (synthetic records only):</p>
            <textarea readOnly rows={4} value={curl} aria-label="Example feed command" className="font-mono text-xs" onFocus={(e) => e.currentTarget.select()} /></>}
        </div>
      )}
      {l.data && l.data.length > 0 && (
        <TableWrap><table><thead><tr><th>Name</th><th>Type</th><th>Created</th><th>By</th><th>State</th><th></th></tr></thead><tbody>
          {l.data.map((k) => (
            <tr key={k.id}><td>{k.label}</td><td>{k.kind === "feed" ? "Data feed" : "Form"}</td><td className="text-xs">{fmtTime(k.created)}</td><td>{k.created_by}</td>
              <td>{k.enabled ? <Badge kind="verified">On</Badge> : <Badge kind="neutral">Off</Badge>}</td>
              <td>{k.enabled && <Btn variant="secondary" onClick={() => api.offIntakeLink(k.id).then(l.reload)}>Turn off</Btn>}</td></tr>
          ))}
        </tbody></table></TableWrap>
      )}
    </Section>
  );
}

export default function Inbox() {
  const { user } = useAuth();
  const d = useLoad(() => api.inbox(), []);
  if (d.loading && !d.data) return <Loading />;
  if (d.error) return <ErrorBox message={d.error} />;
  const rows = d.data ?? [];
  return (
    <div className="space-y-6">
      <Hero kicker="Front door" title="Customer requests"
        line="Requests from your public link wait here. Nothing is analysed or run until a person accepts it." />
      <Section title={`Inbox (${rows.filter((r) => r.status === "received").length} waiting)`}>
        {rows.length === 0 ? <Empty>No requests yet. Create a customer link below and open it in another window.</Empty> : (
          <TableWrap><table>
            <thead><tr><th>ID</th><th>Received</th><th>From</th><th>Request</th><th>Decision</th></tr></thead>
            <tbody>{rows.map((r) => <Row key={r.id} r={r} onDone={d.reload} canAct={can(user, "analyst")} />)}</tbody>
          </table></TableWrap>
        )}
      </Section>
      {can(user, "admin") && <Links />}
    </div>
  );
}

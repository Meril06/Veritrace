import { useState } from "react";
import { RegClock, RegKind, RegLevel, Regulatory as RegData, api } from "../api";
import { Btn } from "../motion";
import { Badge, BadgeKind, Empty, ErrorBox, Loading, Section, fmtTime, useLoad } from "../ui";
import { can, useAuth } from "../auth";

const LEVEL: Record<RegLevel, { kind: BadgeKind; text: string }> = {
  likely: { kind: "attention", text: "Likely reportable" },
  possible: { kind: "inferred", text: "Possibly reportable" },
  not_established: { kind: "neutral", text: "Not established" },
};
const CLOCK_KIND: Record<RegClock["state"], BadgeKind> = { on_track: "observed", at_risk: "attention", breached: "severe", met: "verified" };
const CLOCK_TEXT: Record<RegClock["state"], string> = { on_track: "On track", at_risk: "At risk", breached: "Deadline passed", met: "Filed in time" };
const NAME: Record<RegKind, string> = { cert_in: "CERT-In report", dpdp_board: "Data Protection Board report", dpdp_principals: "Notice to affected people" };

function left(s: number | null) {
  if (s === null) return "";
  const a = Math.abs(s), h = Math.floor(a / 3600), m = Math.floor((a % 3600) / 60);
  return `${s < 0 ? "over by " : ""}${h}h ${m}m${s < 0 ? "" : " left"}`;
}

export function Clock({ c }: { c: RegClock }) {
  return (
    <div className="card p-3 flex flex-wrap items-center gap-3">
      <strong>{c.name}</strong>
      <Badge kind={CLOCK_KIND[c.state]}>{CLOCK_TEXT[c.state]}</Badge>
      <span className="mono text-xs">due {fmtTime(c.due_at)}</span>
      {c.remaining_s !== null && <span className="mono text-xs">{left(c.remaining_s)}</span>}
      {c.note && <span className="text-xs w-full">{c.note}</span>}
    </div>
  );
}

export default function RegulatoryPanel({ id }: { id: string }) {
  const { user, authEnabled } = useAuth();
  const load = useLoad(() => api.regulatory(id), [id]);
  const [data, setData] = useState<RegData | null>(null);
  const g = data ?? load.data;
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [f, setF] = useState({ personal_data: "unknown", noticed_at: "", org_name: "", contact_name: "", contact_email: "", contact_phone: "", extent: "", impact: "" });
  const [typed, setTyped] = useState("");
  const approver = authEnabled && user ? user.username : typed;
  const [note, setNote] = useState("");
  const [pick, setPick] = useState<Record<string, boolean>>({});
  const [ref, setRef] = useState<Record<string, string>>({});
  const set = (k: string) => (e: { target: { value: string } }) => setF({ ...f, [k]: e.target.value });

  async function go(fn: () => Promise<RegData>) {
    setBusy(true); setError(null);
    try { setData(await fn()); } catch (e) { setError((e as Error).message); } finally { setBusy(false); }
  }
  const classify = () => go(() => {
    const body: Record<string, string> = { actor: approver || "analyst" };
    Object.entries(f).forEach(([k, v]) => { if (v) body[k] = v; });
    return api.regClassify(id, body);
  });

  if (load.loading && !g) return <Loading />;
  const rd = g && g.exists ? g : null;

  return (
    <Section title="Regulatory reporting (India)">
      <p className="text-sm mb-3">
        Which legal reports this case may trigger, drafted from stored findings only. A different named approver decides, and VERITRACE never sends
        anything to a regulator. These are drafts, not legal advice.
      </p>
      {error && <ErrorBox message={error} />}
      {load.error && <ErrorBox message={load.error} />}

      <div className="card p-4 grid gap-2 mb-4">
        <strong>Facts only you know</strong>
        <label htmlFor="rg-nt">When did the organisation first notice this? (UTC, like 2026-11-28T09:30:00Z. Blank = when the case was opened.)</label>
        <input id="rg-nt" value={f.noticed_at} onChange={set("noticed_at")} placeholder="2026-11-28T09:30:00Z" />
        <label htmlFor="rg-pd">Did the affected account or system hold personal data of customers or staff?</label>
        <select id="rg-pd" value={f.personal_data} onChange={set("personal_data")}>
          <option value="unknown">Don't know yet</option><option value="yes">Yes</option><option value="no">No</option>
        </select>
        <label htmlFor="rg-on">Organisation name</label><input id="rg-on" value={f.org_name} onChange={set("org_name")} />
        <label htmlFor="rg-cn">Contact person</label><input id="rg-cn" value={f.contact_name} onChange={set("contact_name")} />
        <label htmlFor="rg-ce">Contact email</label><input id="rg-ce" value={f.contact_email} onChange={set("contact_email")} />
        <label htmlFor="rg-cp">Contact phone</label><input id="rg-cp" value={f.contact_phone} onChange={set("contact_phone")} />
        <label htmlFor="rg-ex">How many people and what kinds of data (if known)</label><input id="rg-ex" value={f.extent} onChange={set("extent")} />
        <label htmlFor="rg-im">Likely impact on those people (if known)</label><input id="rg-im" value={f.impact} onChange={set("impact")} />
        {!(authEnabled && user) && (<><label htmlFor="rg-who">Your name</label><input id="rg-who" value={typed} onChange={(e) => setTyped(e.target.value)} /></>)}
        <div><Btn variant="primary" disabled={busy || !can(user, "analyst")} onClick={classify}>{rd ? "Classify again" : "Classify and draft"}</Btn></div>
      </div>

      {!rd && <Empty>Not classified yet. Run analysis and reasoning, then classify.</Empty>}

      {rd && (
        <>
          {rd.stale && <Badge kind="attention">Out of date: the case changed since this was classified. Classify again before approving.</Badge>}
          <div className="grid gap-2 my-3">{rd.clocks.length ? rd.clocks.map((c) => <Clock key={c.kind} c={c} />) : <p className="text-sm">No filing is required, so no clock is running.</p>}</div>

          <div className="card p-4 grid gap-2 mb-3">
            <div><Badge kind={LEVEL[rd.classification.cert_in.applies].kind}>CERT-In: {LEVEL[rd.classification.cert_in.applies].text}</Badge>{" "}
              <span className="text-sm">{rd.classification.cert_in.types.join("; ")}</span></div>
            <p className="text-sm">{rd.classification.cert_in.reason}</p>
            <div><Badge kind={LEVEL[rd.classification.dpdp.applies].kind}>DPDP: {LEVEL[rd.classification.dpdp.applies].text}</Badge></div>
            <p className="text-sm">{rd.classification.dpdp.reason}</p>
            {!rd.classification.dpdp.in_force && <p className="text-sm">The DPDP breach duty starts on {rd.classification.dpdp.in_force_from}. Until then these drafts are readiness material.</p>}
            {rd.classification.open_questions.map((q) => <p key={q} className="text-sm"><strong>Open question:</strong> {q}</p>)}
            <p className="mono text-xs">Rule-based proposal, classified by {rd.classified_by}. Reasoning leading hypothesis: {rd.classification.leading_hypothesis ?? "not available"}.</p>
          </div>

          {(Object.keys(rd.drafts) as RegKind[]).map((k) => {
            const d = rd.drafts[k]!, fl = rd.filings[k];
            return (
              <details key={k} className="card p-3 mb-2">
                <summary><strong>{NAME[k]}</strong> <Badge kind={fl?.status === "submitted" ? "verified" : fl?.status === "approved" ? "observed" : "neutral"}>{fl?.status.replace("_", " ")}</Badge>{" "}
                  {!d.verification.passed && <Badge kind="failed">Failed text check</Badge>}</summary>
                <p className="text-xs my-2">To: {d.to}</p>
                {d.open_fields.length > 0 && <p className="text-sm"><strong>Still open:</strong> {d.open_fields.join("; ")}</p>}
                <pre className="whitespace-pre-wrap text-sm mono">{d.body}</pre>
                <Btn variant="secondary" onClick={() => navigator.clipboard?.writeText(d.body)}>Copy text</Btn>
                {fl?.status === "approved" && can(user, "approver") && (
                  <div className="grid gap-2 mt-3">
                    <label htmlFor={`ref-${k}`}>Reference number given by the regulator after you filed it yourself</label>
                    <input id={`ref-${k}`} value={ref[k] ?? ""} onChange={(e) => setRef({ ...ref, [k]: e.target.value })} />
                    <div><Btn variant="primary" disabled={busy || !(ref[k] ?? "").trim()} onClick={() => go(() => api.regSubmitted(id, k, { approver, reference: ref[k], acknowledge_open_fields: true }))}>
                      Record as filed</Btn></div>
                  </div>
                )}
                {fl?.status === "submitted" && <p className="mono text-xs mt-2">Filed {fmtTime(fl.submitted_at!)}, reference {fl.reference}</p>}
              </details>
            );
          })}

          {rd.status === "proposed" && Object.keys(rd.drafts).length > 0 && can(user, "approver") && (
            <div className="card p-4 grid gap-2 mt-3">
              <strong>Approve (a person other than {rd.classified_by})</strong>
              {(Object.keys(rd.drafts) as RegKind[]).map((k) => (
                <label key={k}><input type="checkbox" checked={!!pick[k]} onChange={(e) => setPick({ ...pick, [k]: e.target.checked })} /> File: {NAME[k]}</label>
              ))}
              <label htmlFor="rg-note">Why (at least 10 characters)</label>
              <input id="rg-note" value={note} onChange={(e) => setNote(e.target.value)} />
              <div><Btn variant="primary" disabled={busy || note.trim().length < 10 || !approver}
                onClick={() => go(() => api.regApprove(id, { approver, note, file: (Object.keys(pick) as RegKind[]).filter((k) => pick[k]) }))}>Approve decision</Btn></div>
            </div>
          )}
          {rd.status === "approved" && <p className="mono text-xs mt-2">Approved by {rd.approved_by} {rd.approved_at && fmtTime(rd.approved_at)}: {rd.approval_note}</p>}
          <p className="mt-3"><a className="btn btn-secondary" href={api.regPackUrl(id)} target="_blank" rel="noreferrer">Download evidence pack (JSON)</a></p>
          <p className="text-xs mt-2">{rd.notice}</p>
        </>
      )}
    </Section>
  );
}

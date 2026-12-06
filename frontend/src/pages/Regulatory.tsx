import { Fragment, useEffect, useState } from "react";
import { RegClock, RegKind, RegLevel, Regulatory as RegData, api } from "../api";
import { Btn, TabPanel, Tabs } from "../motion";
import { Badge, BadgeKind, Empty, ErrorBox, Loading, Section, fmtTime, useLoad } from "../ui";
import { can, useAuth } from "../auth";

const LEVEL: Record<RegLevel, { kind: BadgeKind; text: string; cls: string }> = {
  likely: { kind: "attention", text: "Likely reportable", cls: "verdict-likely" },
  possible: { kind: "inferred", text: "Possibly reportable", cls: "verdict-possible" },
  not_established: { kind: "neutral", text: "Not established", cls: "" },
};
const CLOCK_KIND: Record<RegClock["state"], BadgeKind> = { on_track: "observed", at_risk: "attention", breached: "severe", met: "verified" };
const CLOCK_TEXT: Record<RegClock["state"], string> = { on_track: "On track", at_risk: "At risk", breached: "Deadline passed", met: "Filed in time" };
const NAME: Record<RegKind, string> = { cert_in: "CERT-In report", dpdp_board: "Data Protection Board report", dpdp_principals: "Notice to affected people" };
const OPEN = /(\[TO COMPLETE:[^\]]*\])/;

function left(s: number | null) {
  if (s === null) return "";
  const a = Math.abs(s), h = Math.floor(a / 3600), m = Math.floor((a % 3600) / 60);
  return s < 0 ? `${h}h ${m}m over` : `${h}h ${m}m left`;
}

/** Share of the period used. A filed clock is measured at the moment it was filed. */
function used(c: RegClock): number {
  const t0 = Date.parse(c.starts_at), due = Date.parse(c.due_at);
  const end = c.submitted_at ? Date.parse(c.submitted_at) : Date.now();
  return Math.max(0, Math.min(1, (end - t0) / (due - t0)));
}

export function Clock({ c, compact = false }: { c: RegClock; compact?: boolean }) {
  const pct = Math.round(used(c) * 100);
  return (
    <div className={`clock clock-${c.state}`}>
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <strong>{c.name}</strong>
        <Badge kind={CLOCK_KIND[c.state]}>{CLOCK_TEXT[c.state]}</Badge>
        {c.remaining_s !== null && <span className={compact ? "mono" : "clock-time"}>{left(c.remaining_s)}</span>}
        <span className="mono ml-auto">due {fmtTime(c.due_at)}</span>
      </div>
      <div className="clockbar" role="progressbar" aria-label={`${c.name}: ${pct}% of the ${c.hours}-hour period used`} aria-valuemin={0} aria-valuemax={100} aria-valuenow={pct}>
        <span style={{ width: `${pct}%` }} />
      </div>
      {c.note && <p className="step-note">{c.note}</p>}
    </div>
  );
}

function Doc({ text }: { text: string }) {
  return <>{text.split(OPEN).map((part, i) => (OPEN.test(part) ? <mark key={i} className="openfield">{part.replace(/^\[|\]$/g, "")}</mark> : <Fragment key={i}>{part}</Fragment>))}</>;
}

export default function RegulatoryPanel({ id }: { id: string }) {
  const { user, authEnabled } = useAuth();
  const load = useLoad(() => api.regulatory(id), [id]);
  const [data, setData] = useState<RegData | null>(null);
  const g = data ?? load.data;
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [f, setF] = useState({ personal_data: "unknown", noticed_at: "", org_name: "", contact_name: "", contact_email: "", contact_phone: "", extent: "", impact: "" });
  const [typed, setTyped] = useState("");
  const who = authEnabled && user ? user.username : typed;
  const [note, setNote] = useState("");
  const [pick, setPick] = useState<Record<string, boolean>>({});
  const [ref, setRef] = useState<Record<string, string>>({});
  const [tab, setTab] = useState<RegKind>("cert_in");
  const [copied, setCopied] = useState<string | null>(null);
  // Start the form from what is already stored, so "Classify again" never wipes a value the person cannot see.
  const [seeded, setSeeded] = useState(false);
  useEffect(() => {
    if (seeded || !g || !g.exists) return;
    const i = g.inputs;
    setF({ personal_data: i.personal_data, noticed_at: i.noticed_at, org_name: i.org_name ?? "", contact_name: i.contact_name ?? "", contact_email: i.contact_email ?? "",
      contact_phone: i.contact_phone ?? "", extent: i.extent ?? "", impact: i.impact ?? "" });
    setSeeded(true);
  }, [g, seeded]);
  const set = (k: string) => (e: { target: { value: string } }) => setF({ ...f, [k]: e.target.value });

  async function go(fn: () => Promise<RegData>, ok: string) {
    setBusy(true); setError(null); setDone(null);
    try { setData(await fn()); setDone(ok); } catch (e) { setError((e as Error).message); } finally { setBusy(false); }
  }
  const classify = () => go(() => {
    const body: Record<string, string> = { actor: who || "analyst" };
    Object.entries(f).forEach(([k, v]) => { body[k] = v; });   // an empty field clears the stored value
    return api.regClassify(id, body);
  }, "Classified. The drafts below match the case as it stands now.");

  if (load.loading && !g) return <Loading />;
  const rd = g && g.exists ? g : null;
  const kinds = rd ? (Object.keys(rd.drafts) as RegKind[]) : [];
  const active: RegKind = kinds.includes(tab) ? tab : kinds[0];
  const required = rd ? kinds.filter((k) => rd.filings[k]?.status !== "not_required") : [];
  const allFiled = !!rd && rd.status === "approved" && required.length > 0 && required.every((k) => rd.filings[k]?.status === "submitted");
  const step = !rd ? 0 : rd.status === "proposed" ? 1 : allFiled || (rd.status === "approved" && required.length === 0) ? 3 : 2;
  const STEPS = ["Classify and draft", "Approve", "File and record"];
  const noteShort = note.trim().length < 10;
  const why = !who ? "Enter your name in the form on the left." : noteShort ? "Write a reason of at least 10 characters." : null;

  return (
    <Section title="Regulatory reporting (India)">
      <p className="text-sm mb-4 max-w-[75ch]">
        Which legal reports this case may trigger, drafted from stored findings only. A different named person approves. VERITRACE never sends anything to a regulator,
        and these drafts are not legal advice.
      </p>

      <ol className="rail mb-5" aria-label="Reporting steps">
        {STEPS.map((s, i) => (
          <li key={s} className={i < step ? "done" : i === step ? "now" : ""} style={{ ["--d" as string]: `${i * 60}ms` }} aria-current={i === step ? "step" : undefined}>
            <span className="node" aria-hidden="true" />{i + 1}. {s}
            <span className="sr-only">{i < step ? " (done)" : i === step ? " (current)" : " (not reached)"}</span>
          </li>
        ))}
      </ol>

      <div role="status" aria-live="polite">
        {error && <ErrorBox message={error} />}
        {load.error && <ErrorBox message={load.error} />}
        {done && <p className="text-sm mb-3"><Badge kind="verified">Done</Badge> {done}</p>}
      </div>

      <div className="reg-grid">
        <div className="card p-4 reg-facts">
          <fieldset>
            <legend>When it was noticed</legend>
            <label htmlFor="rg-nt">Time the organisation first noticed (UTC)</label>
            <input id="rg-nt" value={f.noticed_at} onChange={set("noticed_at")} placeholder="2026-11-28T09:30:00Z" aria-describedby="rg-nt-h" />
            <p id="rg-nt-h" className="hint">The 6-hour clock starts here. Blank means the time the case was opened. If you noticed earlier, enter that time.</p>
          </fieldset>
          <fieldset>
            <legend>Personal data</legend>
            <label htmlFor="rg-pd">Did the affected account or system hold personal data of customers or staff?</label>
            <select id="rg-pd" value={f.personal_data} onChange={set("personal_data")}>
              <option value="unknown">Don't know yet</option><option value="yes">Yes</option><option value="no">No</option>
            </select>
            <label htmlFor="rg-ex">Number of people and kinds of data (if known)</label>
            <input id="rg-ex" value={f.extent} onChange={set("extent")} />
            <label htmlFor="rg-im">Likely impact on those people (if known)</label>
            <input id="rg-im" value={f.impact} onChange={set("impact")} />
          </fieldset>
          <fieldset>
            <legend>Who files</legend>
            <label htmlFor="rg-on">Organisation name</label><input id="rg-on" value={f.org_name} onChange={set("org_name")} />
            <label htmlFor="rg-cn">Contact person</label><input id="rg-cn" value={f.contact_name} onChange={set("contact_name")} />
            <label htmlFor="rg-ce">Contact email</label><input id="rg-ce" type="email" value={f.contact_email} onChange={set("contact_email")} />
            <label htmlFor="rg-cp">Contact phone</label><input id="rg-cp" value={f.contact_phone} onChange={set("contact_phone")} />
            {!(authEnabled && user) && (<><label htmlFor="rg-who">Your name</label><input id="rg-who" value={typed} onChange={(e) => setTyped(e.target.value)} /></>)}
          </fieldset>
          <Btn variant="primary" disabled={busy || !can(user, "analyst")} onClick={classify}>{rd ? "Classify again" : "Classify and draft"}</Btn>
          {!can(user, "analyst") && <p className="step-note">Your role cannot classify cases.</p>}
        </div>

        <div className="grid gap-4 min-w-0">
          {!rd && <Empty>This case has not been classified. Run analysis and reasoning, answer what you can on the left, then choose Classify and draft.</Empty>}

          {rd && (
            <>
              {rd.stale && <div className="ask"><strong>The case changed after it was classified.</strong> Choose Classify again so the drafts match the current records. Approval is blocked until then.</div>}

              <div className="flex items-center justify-between gap-3">
                <h3>Legal clocks</h3>
                <Btn variant="secondary" onClick={() => { setData(null); load.reload(); }}>Refresh</Btn>
              </div>
              <div className="grid gap-2" aria-label="Legal clocks">
                {rd.clocks.length ? rd.clocks.map((c) => <Clock key={c.kind} c={c} />) : <p className="text-sm">No filing is required for this case, so no clock is running.</p>}
              </div>

              <div className="verdicts">
                {([["CERT-In", rd.classification.cert_in.applies, rd.classification.cert_in.types.join("; "), rd.classification.cert_in.reason],
                   ["DPDP personal data breach", rd.classification.dpdp.applies, "", rd.classification.dpdp.reason]] as const).map(([t, lv, types, reason]) => (
                  <div key={t} className={`verdict ${LEVEL[lv].cls}`}>
                    <h3>{t}</h3>
                    <Badge kind={LEVEL[lv].kind}>{LEVEL[lv].text}</Badge>
                    {types && <p className="text-sm mt-2"><strong>{types}</strong></p>}
                    <p className="text-sm mt-2">{reason}</p>
                  </div>
                ))}
              </div>
              {!rd.classification.dpdp.in_force && <p className="text-sm">The DPDP breach duty starts on 13 May 2027. Until then the DPDP drafts and clock are readiness material.</p>}
              {rd.classification.open_questions.map((q) => (
                <div key={q} className="ask flex flex-wrap items-center gap-3">
                  <span><strong>One answer needed:</strong> {q}</span>
                  <Btn variant="secondary" onClick={() => document.getElementById("rg-pd")?.focus()}>Answer it</Btn>
                </div>
              ))}
              <p className="mono">Rule-based proposal by {rd.classified_by}. Malicious-explanation rating from reasoning: {rd.classification.leading_hypothesis ?? "not available"}.</p>

              {kinds.length > 0 && (
                <div>
                  <h3 className="mb-2">Drafts</h3>
                  <Tabs tabs={kinds.map((k) => ({ id: k, label: NAME[k] }))} active={active} onChange={setTab} group="regulatory-drafts" />
                  <TabPanel id={active}>
                    {(() => {
                      const d = rd.drafts[active]!, fl = rd.filings[active];
                      return (
                        <div className="grid gap-3">
                          <div className="draft-head">
                            <Badge kind={fl?.status === "submitted" ? "verified" : fl?.status === "approved" ? "observed" : "neutral"}>{fl?.status.replace("_", " ")}</Badge>
                            <Badge kind={d.verification.passed ? "observed" : "failed"}>{d.verification.passed ? "Text check passed" : "Text check failed"}</Badge>
                            {d.open_fields.length > 0 && <Badge kind="attention">{d.open_fields.length} open {d.open_fields.length === 1 ? "field" : "fields"}</Badge>}
                            <Btn variant="secondary" className="ml-auto" onClick={() => { navigator.clipboard?.writeText(d.body); setCopied(active); setTimeout(() => setCopied(null), 2000); }}>
                              {copied === active ? "Copied" : "Copy text"}
                            </Btn>
                          </div>
                          <p className="text-sm"><strong>Send to:</strong> {d.to}</p>
                          {!d.verification.passed && <ErrorBox message={`${d.verification.reason}. Classify again; this draft cannot be approved.`} />}
                          {d.open_fields.length > 0 && <p className="text-sm"><strong>Still to complete:</strong> {d.open_fields.join("; ")}.</p>}
                          <article className="draft-doc" aria-label={d.title}>
                            {d.sections.map((s) => (<section key={s.heading}><h4>{s.heading}</h4><p><Doc text={s.text} /></p></section>))}
                          </article>
                          {fl?.status === "approved" && can(user, "approver") && (
                            <div className="card p-4 grid gap-2">
                              <strong>Record that you filed it</strong>
                              <p className="text-sm">VERITRACE does not send this. File it yourself with the regulator, then enter the reference number you were given.</p>
                              <label htmlFor={`ref-${active}`}>Regulator's reference number</label>
                              <input id={`ref-${active}`} value={ref[active] ?? ""} onChange={(e) => setRef({ ...ref, [active]: e.target.value })} />
                              <div><Btn variant="primary" disabled={busy || !(ref[active] ?? "").trim() || !who}
                                onClick={() => go(() => api.regSubmitted(id, active, { approver: who, reference: ref[active], acknowledge_open_fields: true }), "Recorded as filed. The clock result is in the audit trail.")}>Record as filed</Btn></div>
                              {d.open_fields.length > 0 && <p className="step-note">Recording confirms you completed the open fields yourself.</p>}
                            </div>
                          )}
                          {fl?.status === "submitted" && <p className="mono">Filed {fmtTime(fl.submitted_at!)}. Reference {fl.reference}.</p>}
                        </div>
                      );
                    })()}
                  </TabPanel>
                </div>
              )}

              {rd.status === "proposed" && kinds.length > 0 && can(user, "approver") && (
                <div className="card p-4 grid gap-2">
                  <h3>Approve</h3>
                  <p className="text-sm">Choose what to file. Someone other than {rd.classified_by} must approve. Unticked drafts are recorded as not required.</p>
                  {kinds.map((k) => (
                    <label key={k} className="flex items-center gap-2" style={{ fontWeight: 400 }}>
                      <input type="checkbox" style={{ width: "auto" }} checked={!!pick[k]} onChange={(e) => setPick({ ...pick, [k]: e.target.checked })} />
                      File: {NAME[k]}
                    </label>
                  ))}
                  <label htmlFor="rg-note">Reason for this decision</label>
                  <input id="rg-note" value={note} onChange={(e) => setNote(e.target.value)} aria-describedby="rg-why" />
                  <div className="flex flex-wrap items-center gap-3">
                    <Btn variant="primary" disabled={busy || !!why || rd.stale}
                      onClick={() => go(() => api.regApprove(id, { approver: who, note, file: kinds.filter((k) => pick[k]) }), "Decision approved. Filings you ticked can now be recorded as filed.")}>Approve decision</Btn>
                    <span id="rg-why" className="step-note">{rd.stale ? "Classify again first." : why}</span>
                  </div>
                </div>
              )}
              {rd.status === "proposed" && !can(user, "approver") && <p className="text-sm">An approver must review this. Your role can classify and draft but not approve.</p>}
              {rd.status === "approved" && <p className="mono">Approved by {rd.approved_by}, {rd.approved_at && fmtTime(rd.approved_at)}. Reason: {rd.approval_note}</p>}

              <p><a className="btn btn-secondary" href={api.regPackUrl(id)} target="_blank" rel="noreferrer">Download evidence pack (JSON)</a></p>
              <p className="text-xs max-w-[75ch]">{rd.notice}</p>
            </>
          )}
        </div>
      </div>
    </Section>
  );
}

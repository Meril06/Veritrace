import { FormEvent, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { api, DemoCase, Triage } from "../api";
import { TiltCard } from "../ui-kit/motion/TiltCard";
import { Btn, Row } from "../motion";
import { Badge, Empty, ErrorBox, Loading, Section, TableWrap, fmtTime, useLoad, Hero } from "../ui";
import { Stamp } from "../viz";
import { STATUS_LABEL, STATUS_KIND } from "./ServiceDetail";

const FAULTS: { id: string; label: string; body?: { kind: string; task?: string; times?: number; analyzer?: string } }[] = [
  { id: "none", label: "None" },
  { id: "retry", label: "Analysis tool times out once, then recovers", body: { kind: "tool_timeout", task: "T-02", times: 1 } },
  { id: "fallback", label: "Analysis tool fails twice, fallback used", body: { kind: "tool_timeout", task: "T-02", times: 2 } },
  { id: "email", label: "Email analyzer fails, text extractor used", body: { kind: "analyzer_failure", analyzer: "email_analyzer" } },
  { id: "drift", label: "A sandbox change disappears after execution (verification must catch it)", body: { kind: "sandbox_drift" } },
];

function TriageBox({ onPick }: { onPick: (type: string) => void }) {
  const [text, setText] = useState("");
  const [res, setRes] = useState<Triage | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const ask = (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setErr("");
    api.triage(text.trim(), []).then(setRes).catch((x) => setErr(String(x.message ?? x))).finally(() => setBusy(false));
  };
  return (
    <div className="card p-4 border-l-4 border-l-sky">
      <h3 className="font-medium">Not sure which service? Describe it</h3>
      <form onSubmit={ask} className="mt-2 space-y-2">
        <label htmlFor="triage-text" className="sr-only">Describe the problem</label>
        <textarea id="triage-text" rows={2} value={text} onChange={(e) => setText(e.target.value)}
          placeholder="For example: an employee clicked a link in a strange email, or our admin account logged in from two countries." />
        <Btn variant="secondary" type="submit" disabled={busy || text.trim().length < 5}>{busy ? "Reading" : "Suggest a service"}</Btn>
      </form>
      {err && <p className="text-sm mt-2 text-clay" role="alert">{err}</p>}
      {res && (
        <div className="mt-3 text-sm space-y-2" aria-live="polite">
          <div className="flex flex-wrap items-center gap-2">
            <Stamp tone={res.source === "ai" ? "clay" : "blue"}>{res.source === "ai" ? "AI-drafted" : "Rule-based"}</Stamp>
            <strong>{res.service === "unclear" ? "Not clear yet" : res.service === "signin" ? "Sign-in investigation" : res.service === "script" ? "Script / file triage" : "Phishing investigation"}</strong>
          </div>
          <p>{res.reason}</p>
          {res.evidence_needed.length > 0 && (
            <div><span className="font-medium">Evidence to send:</span>
              <ul className="list-disc ml-5">{res.evidence_needed.map((x) => <li key={x}>{x}</li>)}</ul></div>
          )}
          {res.quote && (
            <p>Illustrative quote: <strong>{res.quote.currency} {res.quote.price}</strong>, {res.quote.includes}, {res.quote.turnaround}.
              <span className="block text-xs">{res.quote.note}</span></p>
          )}
          {res.note && <p className="text-xs">{res.note}</p>}
          {res.service !== "unclear" && <Btn variant="paper" onClick={() => onPick(res.service)}>Use this service</Btn>}
        </div>
      )}
    </div>
  );
}

function RequestForm({ type }: { type: string }) {
  const signin = type === "signin";
  const nav = useNavigate();
  const [customer, setCustomer] = useState("");
  const [request, setRequest] = useState("");
  const [files, setFiles] = useState<File[]>([]);
  const [fault, setFault] = useState("none");
  const [date, setDate] = useState("");
  const [asset, setAsset] = useState("");
  const [context, setContext] = useState("");
  const [impact, setImpact] = useState("");
  const [indicator, setIndicator] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const samples = useLoad(() => api.demoCases(), []);
  const mine = (samples.data ?? []).filter((c) => c.service_type === type);
  async function loadSample(c: DemoCase) {
    setError(null);
    try {
      const loaded = await Promise.all(c.files.map(async (n) => new File([await api.demoFile(c.id, n)], n)));
      setFiles(loaded);
      setCustomer("Demo customer");
      setRequest(c.request);
      const f = FAULTS.find((x) => x.body && c.fault && x.body.kind === c.fault.kind && (x.body.times ?? 1) === (c.fault.times ?? 1));
      setFault(f ? f.id : "none");
    } catch (err) {
      setError((err as Error).message);
    }
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const svc = await api.createService({
        service_type: type,
        customer: customer.trim(),
        request: request.trim(),
        incident_date: date || undefined,
        affected_asset: asset.trim() || undefined,
        context: context.trim() || undefined,
        business_impact: impact.trim() || undefined,
        simulate_failure: FAULTS.find((f) => f.id === fault)?.body,
      });
      if (files.length) await api.upload(svc.incident_id, files);
      if (!signin && indicator.trim()) await api.submitIndicator(svc.id, indicator.trim());
      await api.advanceService(svc.id);
      nav(`/services/${svc.id}`);
    } catch (err) {
      setError((err as Error).message);
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit} className="card p-4 grid gap-3 md:grid-cols-2">
      <div className="md:col-span-2">
        <div className="text-sm font-medium mb-1">Try a sample case (synthetic data)</div>
        <div className="flex flex-wrap gap-2">
          {mine.map((c) => (
            <Btn key={c.id} type="button" variant="secondary" onClick={() => loadSample(c)}>
              {c.name}
            </Btn>
          ))}
        </div>
        {files.length > 0 && <p className="text-xs mt-1">Loaded: {files.map((f) => f.name).join(", ")}. The file picker below is replaced by these samples.</p>}
      </div>
      <div>
        <label htmlFor="sv-customer">Your name or organisation</label>
        <input id="sv-customer" required value={customer} onChange={(e) => setCustomer(e.target.value)} />
      </div>
      <div>
        <label htmlFor="sv-files">{signin ? "Sign-in log and notes (.csv, .json, .txt)" : "Evidence (.eml, .csv, .json, .txt)"}</label>
        <input
          id="sv-files"
          type="file"
          multiple
          accept=".eml,.csv,.json,.txt"
          onChange={(e) => setFiles(Array.from(e.target.files ?? []))}
        />
      </div>
      {!signin && <div className="md:col-span-2">
        <label htmlFor="sv-indicator">Or submit a suspicious URL, domain, IP or email address (optional)</label>
        <input id="sv-indicator" value={indicator} maxLength={2000} onChange={(e) => setIndicator(e.target.value)}
          placeholder="hxxp://example[.]test/login" />
        <p className="text-xs mt-1">It is stored as evidence and analysed as text. It is never visited, resolved or connected to.</p>
      </div>}
      <div className="md:col-span-2">
        <label htmlFor="sv-request">What do you need? (at least 5 characters)</label>
        <textarea id="sv-request" rows={3} required minLength={5} value={request} onChange={(e) => setRequest(e.target.value)} />
      </div>
      <div>
        <label htmlFor="sv-date">Incident date (optional)</label>
        <input id="sv-date" type="date" value={date} onChange={(e) => setDate(e.target.value)} />
      </div>
      <div>
        <label htmlFor="sv-asset">Affected asset (optional)</label>
        <input id="sv-asset" value={asset} maxLength={200} onChange={(e) => setAsset(e.target.value)} placeholder={signin ? "Account, application or system" : "Mailbox, device or system"} />
      </div>
      <div className="md:col-span-2">
        <label htmlFor="sv-context">Context (optional)</label>
        <textarea id="sv-context" rows={2} maxLength={2000} value={context} onChange={(e) => setContext(e.target.value)} />
      </div>
      <div className="md:col-span-2">
        <label htmlFor="sv-impact">Business impact (optional)</label>
        <input id="sv-impact" maxLength={1000} value={impact} onChange={(e) => setImpact(e.target.value)} />
      </div>
      <div className="md:col-span-2">
        <label htmlFor="sv-fault">Demonstrate recovery (simulated tool failure)</label>
        <select id="sv-fault" value={fault} onChange={(e) => setFault(e.target.value)}>
          {FAULTS.map((f) => (
            <option key={f.id} value={f.id}>
              {f.label}
            </option>
          ))}
        </select>
        <p className="text-xs mt-1">
          The failure is simulated by the platform so the retry, fallback and disclosure can be seen. Leave on None for a normal run.
        </p>
      </div>
      {error && <div className="md:col-span-2"><ErrorBox message={error} /></div>}
      <div className="md:col-span-2">
        <Btn variant="primary" type="submit" disabled={busy || !customer.trim() || request.trim().length < 5}>
          {busy ? "Starting" : "Request service"}
        </Btn>
      </div>
    </form>
  );
}

export default function Services() {
  const cat = useLoad(() => api.catalogue(), []);
  const list = useLoad(() => api.services(), []);
  const [open, setOpen] = useState<string | null>(null);
  return (
    <div className="space-y-6">
      <Hero kicker="Work" title="Services" line="Hand a case to the firm. An AI analyst investigates, proposes fixes, and delivers a client report; a named person approves every change." />
      <ol className="grid grid-cols-2 md:grid-cols-5 gap-3" aria-label="How a service runs">
        {[["Intake", "Evidence is hashed and stored read-only.", "tile-blue"], ["Analysis", "Analysts read each file and record observations.", "tile-sky"],
          ["Risk", "A transparent score with its reasons.", "tile-mist"], ["Response", "Actions need a different person's approval.", "tile-clay"],
          ["Report", "Verified outcome and honest limits.", "tile-paper"]].map(([h, d, c], i) => (
          <li key={h} className={`tile ${c} vt-rise`} style={{ ["--d" as string]: `${i * 70}ms` }}>
            <div className="font-mono text-xs">0{i + 1}</div>
            <div className="font-serif text-lg font-semibold">{h}</div>
            <p className="text-xs mt-1">{d}</p>
          </li>
        ))}
      </ol>
      <TriageBox onPick={(t) => setOpen(t === "script" ? "file_triage" : t)} />
      <Section title="Catalogue">
        {cat.loading && !cat.data && <Loading />}
        {cat.error && <ErrorBox message={cat.error} />}
        <div className="grid gap-4 md:grid-cols-3">
          {cat.data?.map((c) => {
            const body = (
              <>
                <div className="flex flex-wrap items-center gap-2 mb-2">
                  <span className="font-display text-lg font-semibold">{c.name}</span>
                  <Badge kind={c.status === "available" ? "observed" : "unverified"}>
                    {c.status === "available" ? "Available" : "Coming soon"}
                  </Badge>
                </div>
                <p className="text-sm">{c.description}</p>
                {c.accepts && <p className="text-xs mt-2 text-outline">Accepts: {c.accepts}</p>}
                {c.status === "available" && (
                  <div className="mt-4">
                    <Btn variant="primary" aria-expanded={open === c.id} onClick={() => setOpen(open === c.id ? null : c.id)}>
                      Request this service
                    </Btn>
                  </div>
                )}
              </>
            );
            return c.status === "available" ? (
              <TiltCard key={c.id} className="vt-rise rounded-2xl bg-s3 border border-line p-5 hover:border-pri transition-colors">{body}</TiltCard>
            ) : (
              <div key={c.id} className="p-5 rounded-2xl bg-s2 border border-dashed border-line vt-rise">{body}</div>
            );
          })}
        </div>
        {open && (
          <div className="mt-4">
            <RequestForm key={open} type={open} />
          </div>
        )}
      </Section>
      <Section title="Service history">
        {list.loading && !list.data && <Loading />}
        {list.data && list.data.length === 0 && <Empty>No services requested yet.</Empty>}
        {list.data && list.data.length > 0 && (
          <TableWrap>
            <table>
              <thead>
                <tr><th>Service</th><th>Customer</th><th>Status</th><th>Progress</th><th>Updated</th></tr>
              </thead>
              <tbody>
                {list.data.map((s) => (
                  <Row key={s.id}>
                    <td><Link to={`/services/${s.id}`} className="mono">{s.id}</Link> {s.service_name}</td>
                    <td>{s.customer}</td>
                    <td><Badge kind={STATUS_KIND[s.status]}>{STATUS_LABEL[s.status]}</Badge></td>
                    <td>{s.tasks_done} of {s.tasks_total} tasks</td>
                    <td className="mono text-xs">{fmtTime(s.updated_at)}</td>
                  </Row>
                ))}
              </tbody>
            </table>
          </TableWrap>
        )}
      </Section>
    </div>
  );
}

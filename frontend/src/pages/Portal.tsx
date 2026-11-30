import { FormEvent, useState } from "react";
import { Link, useParams, useSearchParams } from "react-router-dom";
import { PortalCase, api } from "../api";
import { Btn } from "../motion";
import { Badge, Empty, ErrorBox, Loading, PageHead, Section, fmtTime, useLoad } from "../ui";

const KIND: Record<string, "verified" | "failed" | "attention" | "neutral"> = {
  completed: "verified", completed_with_unresolved_risks: "attention", partially_completed: "attention",
  failed: "failed", awaiting_evidence: "attention",
};
const dur = (s: number) => (s < 90 ? `${Math.round(s)} sec` : s < 5400 ? `${Math.round(s / 60)} min` : `${(s / 3600).toFixed(1)} h`);

function useCustomer() {
  const [sp] = useSearchParams();
  const c = sp.get("customer") || undefined;
  return { c, q: c ? `?customer=${encodeURIComponent(c)}` : "" };
}

function Stages({ stages }: { stages: PortalCase["stages"] }) {
  const mark = { done: "●", active: "◐", waiting_on_you: "◐", todo: "○" } as const;
  return (
    <ol className="flex flex-wrap gap-x-5 gap-y-2 list-none p-0 my-3" aria-label="Progress">
      {stages.map((s) => (
        <li key={s.name} className={s.state === "todo" ? "text-sm opacity-60" : "text-sm font-medium"}>
          <span aria-hidden="true">{mark[s.state]} </span>{s.name}
          {s.state === "waiting_on_you" && <span className="ml-1"><Badge kind="attention">waiting on you</Badge></span>}
        </li>
      ))}
    </ol>
  );
}

export function PortalList() {
  const { c, q } = useCustomer();
  const cases = useLoad(() => api.portalCases(c), [c]);
  const me = useLoad(() => api.catalogue(), []);
  const [type, setType] = useState("phishing");
  const [request, setRequest] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true); setErr(null);
    try { await api.portalCreate({ service_type: type, request: request.trim() }, c); setRequest(""); cases.reload(); }
    catch (x) { setErr((x as Error).message); } finally { setBusy(false); }
  }
  const live = (me.data ?? []).filter((s) => s.status === "available");
  return (
    <>
      <PageHead kicker={c ? `Previewing ${c}` : "Customer portal"} title="Your security cases" sub="Tell us what happened. We investigate, propose fixes, and a named person approves the risky ones." />
      <Section title="Open a new case">
        <form onSubmit={submit} className="grid gap-2 max-w-[640px]">
          <label htmlFor="pt">What kind of problem?</label>
          <select id="pt" value={type} onChange={(e) => setType(e.target.value)}>
            {(live.length ? live : [{ id: "phishing", name: "Suspicious email" }, { id: "signin", name: "Suspicious sign-in" }]).map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
          </select>
          <label htmlFor="pr">Describe it in a sentence or two</label>
          <textarea id="pr" rows={3} minLength={5} maxLength={2000} value={request} onChange={(e) => setRequest(e.target.value)} required />
          {err && <ErrorBox message={err} />}
          <div><Btn type="submit" variant="primary" disabled={busy}>{busy ? "Opening" : "Open case"}</Btn></div>
        </form>
      </Section>
      <p className="text-sm"><Link to={`/weekly${q}`}>Open your weekly report</Link></p>
      <Section title="Cases">
        {cases.loading ? <Loading /> : cases.error ? <ErrorBox message={cases.error} /> :
          !cases.data?.length ? <Empty>No cases yet.</Empty> : (
            <ul className="list-none p-0 grid gap-3">
              {cases.data.map((k) => (
                <li key={k.id} className="card p-4">
                  <div className="flex flex-wrap items-center gap-2 justify-between">
                    <Link to={`/portal/${k.id}${q}`} className="font-medium">{k.id} · {k.service_name}</Link>
                    <Badge kind={KIND[k.status] ?? "neutral"}>{k.status_label}</Badge>
                  </div>
                  <p className="text-sm my-1">{k.request}</p>
                  <Stages stages={k.stages} />
                </li>
              ))}
            </ul>
          )}
      </Section>
    </>
  );
}

export function PortalCaseView() {
  const { id = "" } = useParams();
  const { c, q } = useCustomer();
  const kase = useLoad(() => api.portalCase(id, c), [id, c]);
  const [files, setFiles] = useState<File[]>([]);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  if (kase.loading) return <Loading />;
  if (kase.error || !kase.data) return <ErrorBox message={kase.error || "Not found"} />;
  const k = kase.data;
  async function upload() {
    setBusy(true); setErr(null); setMsg(null);
    try {
      const r = await api.portalUpload(id, files, c);
      setMsg(r.results.map((x) => `${x.filename}: ${x.outcome}${x.reason ? ` (${x.reason})` : ""}`).join("; "));
      setFiles([]); kase.reload();
    } catch (x) { setErr((x as Error).message); } finally { setBusy(false); }
  }
  async function waive(e: FormEvent) {
    e.preventDefault(); setBusy(true); setErr(null);
    try { await api.portalContinue(id, reason.trim(), c); setReason(""); kase.reload(); }
    catch (x) { setErr((x as Error).message); } finally { setBusy(false); }
  }
  return (
    <>
      <PageHead kicker={<Link to={`/portal${q}`}>← All cases</Link>} title={`${k.id} · ${k.service_name}`}
        sub={<Badge kind={KIND[k.status] ?? "neutral"}>{k.status_label}</Badge>} />
      <Section title="Where it stands">
        <Stages stages={k.stages} />
        {k.headline && <p>{k.headline}</p>}
        <p className="text-sm">
          Protective steps: {k.protective_steps.applied} applied, {k.protective_steps.in_review} in review, {k.protective_steps.total} proposed.
          {" "}Time with us: {dur(k.timing.firm_s)}{k.timing.paused ? " (clock paused while we wait for you)" : ""}.
        </p>
        {k.limitations.length > 0 && (
          <ul className="text-sm">{k.limitations.map((l, i) => <li key={i}>{l}</li>)}</ul>
        )}
      </Section>
      {k.needs_from_you && (
        <Section title="We need something from you">
          <p>{k.needs_from_you.message}</p>
          {k.needs_from_you.items.length > 0 && <ul>{k.needs_from_you.items.map((i, n) => <li key={n}>{i}</li>)}</ul>}
          <label htmlFor="ev">Add files (.eml, logs, screenshots)</label>
          <input id="ev" type="file" multiple onChange={(e) => setFiles(Array.from(e.target.files ?? []))} />
          <div className="my-2"><Btn variant="primary" disabled={busy || !files.length} onClick={() => void upload()}>Upload</Btn></div>
          {k.needs_from_you.can_continue_without && (
            <form onSubmit={waive} className="grid gap-2 max-w-[560px] mt-3">
              <label htmlFor="wr">Cannot provide it? Continue without it (at least 20 characters of reason). The report will say what was not checked.</label>
              <textarea id="wr" rows={2} minLength={20} value={reason} onChange={(e) => setReason(e.target.value)} required />
              <div><Btn type="submit" disabled={busy}>Continue without</Btn></div>
            </form>
          )}
          {msg && <p role="status" className="text-sm">{msg}</p>}
          {err && <ErrorBox message={err} />}
        </Section>
      )}
      <Section title="Report">
        {k.report.available ? (
          <p>
            Version {k.report.version}, {k.report.generated_at ? fmtTime(k.report.generated_at) : ""}.{" "}
            <a href={`/api/portal/cases/${k.id}/report/pdf${q}`}>Download PDF</a>
          </p>
        ) : <Empty>The report is not ready yet.</Empty>}
      </Section>
    </>
  );
}

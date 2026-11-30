import { FormEvent, useEffect, useState } from "react";
import { useLocation } from "react-router-dom";
import { api } from "../api";
import { Btn } from "../motion";
import { Mark } from "../brand";

const KINDS: [string, string][] = [
  ["unsure", "I am not sure"],
  ["phishing", "A suspicious email or link"],
  ["signin", "Strange sign-ins or account activity"],
  ["script", "A suspicious script or command"],
];

function Shell({ children }: { children: React.ReactNode }) {
  return (
    <main className="min-h-screen bg-paper">
      <div className="max-w-[560px] mx-auto px-4 py-8 space-y-4">
        <div className="flex items-center gap-2"><Mark /><span className="font-serif text-xl">VERITRACE</span></div>
        {children}
        <p className="text-xs">This is a prototype that uses synthetic data. Do not send passwords, card numbers or real customer data.</p>
      </div>
    </main>
  );
}

function Form({ token }: { token: string }) {
  const [info, setInfo] = useState<{ label: string } | null>(null);
  const [bad, setBad] = useState(false);
  const [f, setF] = useState({ name: "", contact: "", kind: "unsure", message: "", website: "" });
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [receipt, setReceipt] = useState("");
  useEffect(() => { api.pubInfo(token).then(setInfo).catch(() => setBad(true)); }, [token]);
  const set = (k: string) => (e: { target: { value: string } }) => setF({ ...f, [k]: e.target.value });
  const send = (e: FormEvent) => {
    e.preventDefault();
    setBusy(true); setErr("");
    api.pubSubmit(token, f).then((r) => setReceipt(r.receipt)).catch((x) => setErr(String(x.message ?? x))).finally(() => setBusy(false));
  };
  if (bad) return <Shell><div className="card p-4"><h1>This link is not valid</h1><p className="text-sm">Ask the firm for a new link.</p></div></Shell>;
  if (!info) return <Shell><p role="status">Loading</p></Shell>;
  if (receipt) return (
    <Shell>
      <div className="card p-4 border-l-4 border-l-blue space-y-2" aria-live="polite">
        <h1>Request received</h1>
        <p className="text-sm">Your receipt number is <strong className="font-mono">{receipt}</strong>. Keep it: it is the only way to check the status.</p>
        <a className="underline" href={`/status/${token}/${receipt}`}>Check the status</a>
      </div>
    </Shell>
  );
  return (
    <Shell>
      <div className="card p-4 space-y-3">
        <h1>Ask {info.label} for help</h1>
        <p className="text-sm">Describe what happened. A person at the firm reads every request before any work starts.</p>
        <form onSubmit={send} className="space-y-3">
          <div><label htmlFor="n">Your name</label><input id="n" required maxLength={80} value={f.name} onChange={set("name")} /></div>
          <div><label htmlFor="c">Email or phone to reach you</label><input id="c" required minLength={3} maxLength={120} value={f.contact} onChange={set("contact")} /></div>
          <div><label htmlFor="k">What is it about?</label>
            <select id="k" value={f.kind} onChange={set("kind")}>{KINDS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select></div>
          <div><label htmlFor="m">What happened?</label>
            <textarea id="m" rows={5} required minLength={10} maxLength={2000} value={f.message} onChange={set("message")} /></div>
          <div aria-hidden="true" style={{ position: "absolute", left: "-9999px" }}>
            <label htmlFor="w">Leave this empty</label><input id="w" tabIndex={-1} autoComplete="off" value={f.website} onChange={set("website")} />
          </div>
          {err && <p className="text-sm text-clay" role="alert">{err}</p>}
          <Btn variant="primary" type="submit" disabled={busy}>{busy ? "Sending" : "Send request"}</Btn>
        </form>
      </div>
    </Shell>
  );
}

function Status({ token, receipt }: { token: string; receipt: string }) {
  const [r, setR] = useState<{ stage: string; text: string } | null>(null);
  const [err, setErr] = useState("");
  const load = () => { setErr(""); api.pubStatus(token, receipt).then(setR).catch((x) => setErr(String(x.message ?? x))); };
  useEffect(load, [token, receipt]); // eslint-disable-line react-hooks/exhaustive-deps
  return (
    <Shell>
      <div className="card p-4 space-y-2" aria-live="polite">
        <h1>Request status</h1>
        <div className="font-mono text-xs">{receipt}</div>
        {err && <p className="text-sm text-clay" role="alert">{err}</p>}
        {r && <p>{r.text}</p>}
        <Btn variant="secondary" onClick={load}>Refresh</Btn>
      </div>
    </Shell>
  );
}

export default function PublicPage() {
  const parts = useLocation().pathname.split("/").filter(Boolean);
  if (parts[0] === "status" && parts[1] && parts[2]) return <Status token={parts[1]} receipt={parts[2]} />;
  return <Form token={parts[1] ?? ""} />;
}

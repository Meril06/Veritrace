import { FormEvent, useEffect, useState } from "react";
import { useLocation } from "react-router-dom";
import { api } from "../api";
import { Btn } from "../motion";
import { Mark } from "../brand";
import DotGrid from "../ui-kit/reactbits/DotGrid";
import BlurText from "../ui-kit/reactbits/BlurText";
import { TiltCard } from "../ui-kit/motion/TiltCard";
import { ScrollFlow } from "../flow";
import { FeaturedIcon } from "../ui-kit/untitled";

const KINDS: [string, string][] = [
  ["unsure", "I am not sure"],
  ["phishing", "A suspicious email or link"],
  ["signin", "Strange sign-ins or account activity"],
  ["script", "A suspicious script or command"],
];

function Shell({ children }: { children: React.ReactNode }) {
  return (
    <main className="relative isolate min-h-screen overflow-hidden">
      <div className="absolute inset-0 -z-10 opacity-80" aria-hidden="true">
        <DotGrid dotSize={4} gap={26} baseColor="#2A2A28" activeColor="#8BD6B6" glow={0} proximity={140} />
      </div>
      <div className="ambient" aria-hidden="true" />
      <div className="max-w-[620px] mx-auto px-4 py-10 md:py-16 space-y-6">
        <div className="flex items-center gap-3 vt-rise"><Mark size={34} /><span className="font-display text-2xl font-bold tracking-tight">VERITRACE</span></div>
        {children}
        <p className="text-xs text-on-var text-center pt-2">This is a prototype that uses synthetic data. Do not send passwords, card numbers or real customer data.</p>
      </div>
      <ScrollFlow watch="public" />
    </main>
  );
}

function Panel({ children, tone = "plain" }: { children: React.ReactNode; tone?: "plain" | "ok" }) {
  return (
    <TiltCard className={`vt-rise rounded-3xl bg-s2 border p-6 md:p-8 ${tone === "ok" ? "border-pri" : "border-line"}`} max={2.5} lift={0}>
      {children}
    </TiltCard>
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
  if (bad) return <Shell><Panel><FeaturedIcon name="link_off" tone="warning" /><h1 className="mt-4">This link is not valid</h1><p className="text-sm mt-1">Ask the firm for a new link.</p></Panel></Shell>;
  if (!info) return <Shell><p role="status" className="text-center"><span className="uv-dots" aria-label="Loading"><i /><i /><i /></span></p></Shell>;
  if (receipt) return (
    <Shell>
      <Panel tone="ok">
        <div className="space-y-3" aria-live="polite">
          <FeaturedIcon name="check_circle" size="lg" />
          <h1>Request received</h1>
          <p className="text-sm">Your receipt number is <strong className="font-mono text-pri">{receipt}</strong>. Keep it: it is the only way to check the status.</p>
          <a className="btn btn-primary no-underline" href={`/status/${token}/${receipt}`}>Check the status</a>
        </div>
      </Panel>
    </Shell>
  );
  return (
    <Shell>
      <Panel>
        <h1 className="text-[34px] leading-tight"><BlurText text={`Ask ${info.label} for help`} delay={80} color="#E4E2DF" /></h1>
        <p className="text-sm mt-2 mb-5">Describe what happened. A person at the firm reads every request before any work starts.</p>
        <form onSubmit={send} className="space-y-4">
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
      </Panel>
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
      <Panel>
        <div className="space-y-3" aria-live="polite">
          <FeaturedIcon name="radar" size="lg" />
          <h1>Request status</h1>
          <div className="font-mono text-xs text-pri">{receipt}</div>
          {err && <p className="text-sm text-acc-soft" role="alert">{err}</p>}
          {r && <p className="text-on text-base">{r.text}</p>}
          <Btn variant="secondary" onClick={load}>Refresh</Btn>
        </div>
      </Panel>
    </Shell>
  );
}

export default function PublicPage() {
  const parts = useLocation().pathname.split("/").filter(Boolean);
  if (parts[0] === "status" && parts[1] && parts[2]) return <Status token={parts[1]} receipt={parts[2]} />;
  return <Form token={parts[1] ?? ""} />;
}

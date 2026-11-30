import { FormEvent, useEffect, useState } from "react";
import { api } from "../api";
import { useAuth } from "../auth";
import { LedgerArt, Mark } from "../brand";
import { Btn } from "../motion";

type Mode = "signin" | "signup";

const PROMISES: [string, string][] = [
  ["Every conclusion traced.", "Findings cite the exact evidence and observations behind them."],
  ["Every action justified.", "Nothing changes until a different person approves it."],
  ["Every outcome verified.", "A step counts as done only when the evidence confirms it."],
];

const COMMON = ["password", "qwertyuiop", "welcome123", "changeme", "veritrace"];

function Rule({ ok, children }: { ok: boolean; children: string }) {
  return (
    <li className="flex items-center gap-2">
      <span aria-hidden="true" className={`inline-block w-2.5 h-2.5 border ${ok ? "bg-blue border-blue" : "border-ink"}`} />
      <span>{children}<span className="sr-only">{ok ? " (met)" : " (not met yet)"}</span></span>
    </li>
  );
}

export default function Login() {
  const { refresh } = useAuth();
  const [mode, setMode] = useState<Mode>("signin");
  const [signupOn, setSignupOn] = useState(false);
  const [u, setU] = useState("");
  const [p, setP] = useState("");
  const [p2, setP2] = useState("");
  const [workspace, setWorkspace] = useState("");
  const [display, setDisplay] = useState("");
  const [code, setCode] = useState("");
  const [needCode, setNeedCode] = useState(false);
  const [show, setShow] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    api.authConfig().then((c) => setSignupOn(c.signup_enabled)).catch(() => setSignupOn(false));
  }, []);

  const rules = {
    len: p.length >= 10,
    name: !!p && !!u && !p.toLowerCase().includes(u.trim().toLowerCase()),
    common: !!p && !COMMON.includes(p.toLowerCase()),
    same: !!p && p === p2,
  };
  const signupReady = !!workspace.trim() && u.trim().length >= 3 && rules.len && rules.name && rules.common && rules.same;

  function switchTo(m: Mode) {
    setMode(m); setErr(null); setNeedCode(false); setCode("");
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true); setErr(null);
    try {
      if (mode === "signin") await api.login(u.trim(), p, code.trim());
      else await api.signup({ workspace: workspace.trim(), username: u.trim(), display: display.trim() || undefined, password: p });
      await refresh();
    } catch (x) {
      const m = (x as Error).message;
      if (m.includes("6-digit")) { setNeedCode(true); setErr(null); }
      else { setErr(m); if (mode === "signin") { setP(""); setCode(""); } }
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="min-h-full flex flex-col md:flex-row">
      <aside className="bg-blue text-paper md:w-[44%] md:max-w-[560px] px-6 py-6 md:px-12 md:py-12 flex flex-col">
        <div className="flex items-center gap-3">
          <Mark size={34} onDark />
          <span className="font-serif text-2xl tracking-wide">VERITRACE</span>
        </div>
        <div className="hidden md:flex flex-1 flex-col justify-center gap-10 py-10">
          <div className="vt-rise">
            <span className="tab-chip tab-chip-paper">Case file · secure sign-in</span>
            <h1 className="text-[36px] leading-tight">Investigate an incident the way a <em className="hero-em">case file</em> is kept.</h1>
          </div>
          <ol className="grid gap-4">
            {PROMISES.map(([h, t], i) => (
              <li key={h} className="vt-rise flex items-baseline gap-4 border-t border-dashed border-sky pt-4" style={{ ["--d" as string]: `${120 + i * 90}ms` }}>
                <span className="font-serif text-[30px] leading-none w-12 shrink-0">0{i + 1}</span>
                <span><strong className="block font-medium">{h}</strong><span className="text-[13px]">{t}</span></span>
              </li>
            ))}
          </ol>
          <LedgerArt />
        </div>
        <p className="hidden md:block text-xs">Research prototype. Demo data is synthetic and nothing here touches real systems.</p>
      </aside>

      <main className="flex-1 flex items-start md:items-center justify-center px-4 py-8 md:py-12">
        <form onSubmit={submit} className="vt-rise login-card card relative w-full max-w-[420px] grid gap-4 p-6 pt-9 md:p-8 md:pt-10" noValidate>
          <span className="tab-chip tab-chip-clay login-tab">Authorised access</span>
          <div>
            <h2 className="text-[26px]">{mode === "signin" ? "Welcome back" : "Create your workspace"}</h2>
            <p className="text-sm mt-1">
              {mode === "signin"
                ? "Sign in to continue. Everything you do is recorded under your name."
                : "You become the administrator of a separate workspace. Its data is kept apart from every other workspace."}
            </p>
          </div>

          {signupOn && (
            <div role="tablist" aria-label="Sign in or create a workspace" className="grid grid-cols-2 border border-line rounded overflow-hidden">
              {(["signin", "signup"] as Mode[]).map((m) => (
                <button key={m} type="button" role="tab" aria-selected={mode === m} onClick={() => switchTo(m)}
                  className={`py-2 font-medium ${mode === m ? "bg-blue text-paper" : "bg-paper text-ink hover:bg-mist"}`}>
                  {m === "signin" ? "Sign in" : "Create workspace"}
                </button>
              ))}
            </div>
          )}

          {err && <div className="border-l-4 border-l-clay border border-line bg-clay-tint rounded p-3 text-sm" role="alert">{err}</div>}

          {mode === "signup" && (
            <>
              <div>
                <label htmlFor="lw">Workspace name</label>
                <input id="lw" value={workspace} onChange={(e) => setWorkspace(e.target.value)} placeholder="Your team or company" maxLength={60} required autoFocus />
              </div>
              <div>
                <label htmlFor="ld">Your name <span className="font-normal">(optional)</span></label>
                <input id="ld" value={display} onChange={(e) => setDisplay(e.target.value)} autoComplete="name" maxLength={80} />
              </div>
            </>
          )}

          <div>
            <label htmlFor="lu">Username</label>
            <input id="lu" autoComplete="username" value={u} onChange={(e) => setU(e.target.value)} required autoFocus={mode === "signin"} />
            {mode === "signup" && <p className="text-xs mt-1">3 to 40 characters: lower-case letters, digits, dot, dash or underscore.</p>}
          </div>

          <div>
            <div className="flex items-baseline justify-between">
              <label htmlFor="lp">Password</label>
              <button type="button" className="text-xs underline text-blue" onClick={() => setShow((s) => !s)} aria-pressed={show}>
                {show ? "Hide" : "Show"}
              </button>
            </div>
            <input id="lp" type={show ? "text" : "password"} autoComplete={mode === "signin" ? "current-password" : "new-password"}
              value={p} onChange={(e) => setP(e.target.value)} required />
          </div>

          {mode === "signup" && (
            <>
              <div>
                <label htmlFor="lp2">Repeat the password</label>
                <input id="lp2" type={show ? "text" : "password"} autoComplete="new-password" value={p2} onChange={(e) => setP2(e.target.value)} required />
              </div>
              <ul className="grid gap-1 text-xs" aria-label="Password rules">
                <Rule ok={rules.len}>At least 10 characters</Rule>
                <Rule ok={rules.name}>Does not contain your username</Rule>
                <Rule ok={rules.common}>Not a commonly used password</Rule>
                <Rule ok={rules.same}>Both entries match</Rule>
              </ul>
            </>
          )}

          {mode === "signin" && needCode && (
            <div>
              <label htmlFor="lc">Code from your authenticator app</label>
              <input id="lc" inputMode="numeric" autoComplete="one-time-code" maxLength={7} value={code} onChange={(e) => setCode(e.target.value)} autoFocus />
            </div>
          )}

          <Btn type="submit" variant="primary"
            disabled={busy || (mode === "signin" ? !u || !p || (needCode && code.trim().length < 6) : !signupReady)}>
            {busy ? "Please wait" : mode === "signin" ? "Sign in" : "Create workspace and sign in"}
          </Btn>

          {mode === "signin" && !signupOn && (
            <p className="text-xs">Accounts are created by an administrator. First start: the <b>admin</b> password is in <span className="mono">backend/data/initial-admin-password.txt</span>.</p>
          )}
          {mode === "signin" && signupOn && (
            <p className="text-xs">First start of the server? The <b>admin</b> password is in <span className="mono">backend/data/initial-admin-password.txt</span>.</p>
          )}
        </form>
      </main>
    </div>
  );
}

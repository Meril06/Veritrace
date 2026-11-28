import { FormEvent, useState } from "react";
import { api } from "../api";
import { useAuth } from "../auth";
import { Btn } from "../motion";
import { Badge, Empty, ErrorBox, Loading, Section, TableWrap, fmtTime, useLoad, PageHead } from "../ui";

function TwoStep() {
  const { user, refresh } = useAuth();
  const [pw, setPw] = useState("");
  const [setup, setSetup] = useState<{ secret: string; uri: string } | null>(null);
  const [code, setCode] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);
  const on = !!user?.mfa;

  async function start(e: FormEvent) {
    e.preventDefault(); setErr(null);
    try { setSetup(await api.mfaSetup(pw)); setPw(""); } catch (x) { setErr((x as Error).message); }
  }
  async function enable(e: FormEvent) {
    e.preventDefault(); setErr(null);
    try { await api.mfaEnable(code); setSetup(null); setCode(""); setDone("Two-step sign-in is on."); await refresh(); } catch (x) { setErr((x as Error).message); }
  }
  async function off(e: FormEvent) {
    e.preventDefault(); setErr(null);
    try { await api.mfaDisable(pw, code); setPw(""); setCode(""); setDone("Two-step sign-in is off. Please sign in again."); await refresh(); } catch (x) { setErr((x as Error).message); }
  }
  return (
    <Section title="Two-step sign-in">
      <div className="card p-4 grid gap-2">
        {err && <ErrorBox message={err} />}
        {done && <p className="text-sm">{done}</p>}
        {!on && !setup && (
          <form onSubmit={start} className="grid gap-2">
            <p className="text-sm">Adds a 6-digit code from an authenticator app (any TOTP app) to every sign-in.</p>
            <label htmlFor="mp">Your password</label>
            <input id="mp" type="password" autoComplete="current-password" value={pw} onChange={(e) => setPw(e.target.value)} required />
            <div><Btn type="submit" variant="secondary">Set up</Btn></div>
          </form>
        )}
        {!on && setup && (
          <form onSubmit={enable} className="grid gap-2">
            <p className="text-sm">Add this key to your authenticator app (choose "enter a setup key", time based), then type the code it shows.</p>
            <p className="mono text-sm select-all">{setup.secret}</p>
            <label htmlFor="mc">6-digit code</label>
            <input id="mc" inputMode="numeric" autoComplete="one-time-code" maxLength={7} value={code} onChange={(e) => setCode(e.target.value)} required />
            <div><Btn type="submit" variant="primary">Turn on</Btn></div>
          </form>
        )}
        {on && (
          <form onSubmit={off} className="grid gap-2">
            <p className="text-sm">Two-step sign-in is <b>on</b>. To turn it off, confirm with your password and a current code.</p>
            <label htmlFor="mp2">Your password</label>
            <input id="mp2" type="password" autoComplete="current-password" value={pw} onChange={(e) => setPw(e.target.value)} required />
            <label htmlFor="mc2">6-digit code</label>
            <input id="mc2" inputMode="numeric" value={code} onChange={(e) => setCode(e.target.value)} required />
            <div><Btn type="submit" variant="secondary">Turn off</Btn></div>
          </form>
        )}
      </div>
    </Section>
  );
}

function NewOrg() {
  const [f, setF] = useState({ org: "", username: "", password: "" });
  const [err, setErr] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  async function go(e: FormEvent) {
    e.preventDefault(); setErr(null); setMsg(null);
    try { const r = await api.createOrg(f); setMsg(`Organisation ${r.org} created with its first admin.`); setF({ org: "", username: "", password: "" }); } catch (x) { setErr((x as Error).message); }
  }
  return (
    <Section title="New organisation (platform admins only)">
      <form onSubmit={go} className="card p-4 grid gap-2">
        {err && <ErrorBox message={err} />}
        {msg && <p className="text-sm">{msg}</p>}
        <label htmlFor="oo">Organisation id</label><input id="oo" value={f.org} onChange={(e) => setF({ ...f, org: e.target.value })} required />
        <label htmlFor="ou">First admin username</label><input id="ou" value={f.username} onChange={(e) => setF({ ...f, username: e.target.value })} required />
        <label htmlFor="op">Their password (at least 10 characters)</label><input id="op" type="password" autoComplete="new-password" value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} required />
        <div><Btn type="submit" variant="secondary">Create organisation</Btn></div>
        <p className="text-xs">Its data is kept completely apart from every other organisation.</p>
      </form>
    </Section>
  );
}

export default function Admin() {
  const { user: me } = useAuth();
  const users = useLoad(() => api.users(), []);
  const events = useLoad(() => api.securityEvents(), []);
  const [f, setF] = useState({ username: "", display: "", role: "analyst", password: "" });
  const [err, setErr] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [cur, setCur] = useState("");
  const [next, setNext] = useState("");

  async function add(e: FormEvent) {
    e.preventDefault();
    setErr(null); setMsg(null);
    try {
      await api.addUser({ ...f, display: f.display || undefined });
      setF({ username: "", display: "", role: "analyst", password: "" });
      setMsg("User created.");
      users.reload(); events.reload();
    } catch (x) { setErr((x as Error).message); }
  }
  async function patch(u: string, b: { role?: string; disabled?: boolean; reset_mfa?: boolean }) {
    setErr(null);
    try { await api.patchUser(u, b); users.reload(); events.reload(); } catch (x) { setErr((x as Error).message); }
  }
  async function pw(e: FormEvent) {
    e.preventDefault();
    setErr(null); setMsg(null);
    try { setMsg((await api.changePassword(cur, next)).detail); setCur(""); setNext(""); } catch (x) { setErr((x as Error).message); }
  }

  return (
    <div className="space-y-6">
      <PageHead kicker="Manage" title="Administration" sub="People, two-step sign-in and the security log for your workspace." />
      {err && <ErrorBox message={err} />}
      {msg && <div className="card p-3 text-sm">{msg}</div>}
      <Section title="Users in your organisation">
        {users.loading && !users.data && <Loading />}
        {users.data && (
          <TableWrap>
            <table>
              <thead><tr><th>User</th><th>Role</th><th>Status</th><th>Last sign-in</th><th></th></tr></thead>
              <tbody>
                {users.data.map((u) => (
                  <tr key={u.username}>
                    <td>{u.username} <span className="text-xs">{u.display}</span></td>
                    <td>
                      <select aria-label={`Role of ${u.username}`} className="!w-auto" value={u.role} onChange={(e) => patch(u.username, { role: e.target.value })}>
                        {["client", "viewer", "analyst", "approver", "admin"].map((r) => <option key={r}>{r}</option>)}
                      </select>
                    </td>
                    <td>{u.disabled ? <Badge kind="failed">Disabled</Badge> : <Badge kind="verified">Active</Badge>}</td>
                    <td className="mono text-xs">{u.last_login ? fmtTime(u.last_login) : "never"}</td>
                    <td className="whitespace-nowrap">
                      <button className="underline text-blue" onClick={() => patch(u.username, { disabled: !u.disabled })}>{u.disabled ? "Enable" : "Disable"}</button>
                      {u.mfa && <button className="underline text-blue ml-3" onClick={() => patch(u.username, { reset_mfa: true })}>Reset 2-step</button>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
        )}
        <p className="text-xs mt-1">Viewer reads. Analyst creates and runs. Approver also approves or rejects actions. Admin also manages users. You cannot change your own role.</p>
      </Section>
      <div className="grid gap-4 md:grid-cols-2">
        <Section title="Add a user">
          <form onSubmit={add} className="card p-4 grid gap-2">
            <label htmlFor="nu">Username</label><input id="nu" value={f.username} onChange={(e) => setF({ ...f, username: e.target.value })} required />
            <label htmlFor="nd">Display name (optional)</label><input id="nd" value={f.display} onChange={(e) => setF({ ...f, display: e.target.value })} />
            <label htmlFor="nr">Role</label>
            <select id="nr" value={f.role} onChange={(e) => setF({ ...f, role: e.target.value })}>{["client", "viewer", "analyst", "approver", "admin"].map((r) => <option key={r}>{r}</option>)}</select>
            <label htmlFor="np">Password (at least 10 characters)</label><input id="np" type="password" autoComplete="new-password" value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} required />
            <div><Btn type="submit" variant="primary">Create user</Btn></div>
          </form>
        </Section>
        <Section title="Change your password">
          <form onSubmit={pw} className="card p-4 grid gap-2">
            <label htmlFor="cp">Current password</label><input id="cp" type="password" autoComplete="current-password" value={cur} onChange={(e) => setCur(e.target.value)} required />
            <label htmlFor="cn">New password</label><input id="cn" type="password" autoComplete="new-password" value={next} onChange={(e) => setNext(e.target.value)} required />
            <div><Btn type="submit" variant="secondary">Change password</Btn></div>
            <p className="text-xs">You will be signed out everywhere afterwards.</p>
          </form>
        </Section>
      </div>
      <div className="grid gap-4 md:grid-cols-2 items-start">
        <TwoStep />
        {me?.org === "default" && <NewOrg />}
      </div>
      <Section title="Security log">
        {events.data?.length === 0 && <Empty>Nothing logged yet.</Empty>}
        <TableWrap>
          <table>
            <thead><tr><th>Time</th><th>Event</th><th>User</th><th>Address</th><th>Detail</th></tr></thead>
            <tbody>
              {events.data?.map((e) => (
                <tr key={e.id}><td className="mono text-xs">{fmtTime(e.ts)}</td><td>{e.event.replace(/_/g, " ")}</td><td>{e.username ?? ""}</td><td className="mono text-xs">{e.ip}</td><td className="text-xs">{e.detail}</td></tr>
              ))}
            </tbody>
          </table>
        </TableWrap>
      </Section>
    </div>
  );
}

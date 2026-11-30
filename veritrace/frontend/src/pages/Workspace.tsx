import { FormEvent, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import { Btn } from "../motion";
import { Badge, Empty, ErrorBox, Section, fmtTime, useLoad } from "../ui";

const KIND = { Low: "neutral", Medium: "inferred", High: "attention", Critical: "failed" } as const;

export default function Workspace({ id, onChange }: { id: string; onChange: () => void }) {
  const lc = useLoad(() => api.lifecycle(id), [id]);
  const notes = useLoad(() => api.notes(id), [id]);
  const tl = useLoad(() => api.timeline(id), [id]);
  const rel = useLoad(() => api.related(id), [id]);
  const [err, setErr] = useState<string | null>(null);
  const [target, setTarget] = useState<string | null>(null);
  const [reason, setReason] = useState("");
  const [rtype, setRtype] = useState("");
  const [rtext, setRtext] = useState("");
  const [note, setNote] = useState("");
  const [who, setWho] = useState("");

  function refresh() {
    lc.reload(); notes.reload(); tl.reload(); rel.reload(); onChange();
  }
  async function guard(fn: () => Promise<unknown>) {
    setErr(null);
    try { await fn(); refresh(); } catch (e) { setErr((e as Error).message); }
  }
  async function move(e: FormEvent) {
    e.preventDefault();
    if (!target) return;
    await guard(async () => {
      await api.changeStatus(id, { status: target, reason, resolution_type: rtype || undefined, resolution: rtext });
      setTarget(null); setReason(""); setRtype(""); setRtext("");
    });
  }

  if (!lc.data) return null;
  const d = lc.data;
  const idx = d.states.findIndex((s) => s.id === d.current);
  return (
    <Section title="Case workspace">
      {err && <ErrorBox message={err} />}
      <div className="card p-4 mb-3">
        <ol className="rail" aria-label="Incident lifecycle">
          {d.states.map((s, i) => (
            <li key={s.id} className={i < idx ? "done" : i === idx ? "now" : ""} style={{ ["--d" as string]: `${i * 60}ms` }}
                aria-current={i === idx ? "step" : undefined}>
              <span className="node" aria-hidden="true" />
              {s.label}
              <span className="sr-only">{i < idx ? " (done)" : i === idx ? " (current)" : " (not reached)"}</span>
            </li>
          ))}
        </ol>
      <div className="flex flex-wrap gap-2 items-center mt-4 pt-3 border-t border-line">
        <span className="text-sm font-medium">Move to</span>
        {d.next.map((n) => (
          <Btn key={n} variant="secondary" onClick={() => { setTarget(n); setErr(null); }}>
            {d.states.find((s) => s.id === n)?.label}
          </Btn>
        ))}
        {d.next.length === 0 && <span className="text-sm">No further moves.</span>}
      </div>
      </div>
      {target && (
        <form onSubmit={move} className="card p-3 mb-3 grid gap-2 max-w-[640px]">
          <div className="font-medium">Move to {d.states.find((s) => s.id === target)?.label}</div>
          {target === "contained" && (
            <p className="text-sm">
              Needs an executed and verified action.{" "}
              {d.containment_backing.length ? `Backed by ${d.containment_backing.map((b) => `${b.id} (${b.outcome})`).join(", ")}.` : "None exists yet, so this will be refused."}
            </p>
          )}
          {target === "resolved" && (
            <>
              <label htmlFor="rt">How was it resolved?</label>
              <select id="rt" value={rtype} onChange={(e) => setRtype(e.target.value)} required>
                <option value="">Choose</option>
                {d.resolutions.map((r) => <option key={r.id} value={r.id}>{r.label}</option>)}
              </select>
              <label htmlFor="rx">Resolution (at least 20 characters)</label>
              <textarea id="rx" rows={3} value={rtext} onChange={(e) => setRtext(e.target.value)} required />
            </>
          )}
          {target === "investigating" && ["contained", "resolved", "closed"].includes(d.current) && (
            <>
              <label htmlFor="rr">Why is it being reopened? (at least 10 characters)</label>
              <input id="rr" value={reason} onChange={(e) => setReason(e.target.value)} required />
            </>
          )}
          <div className="flex gap-2">
            <Btn type="submit" variant="primary">Confirm</Btn>
            <Btn type="button" variant="secondary" onClick={() => setTarget(null)}>Cancel</Btn>
          </div>
        </form>
      )}
      {d.resolution_type && (
        <div className="card p-3 mb-3 text-sm">
          <b>Resolution: {d.resolutions.find((r) => r.id === d.resolution_type)?.label}</b>
          {d.false_positive && <> <Badge kind="neutral">False positive</Badge></>}
          <p className="mt-1">{d.resolution}</p>
          <p className="text-xs">{d.resolved_at && fmtTime(d.resolved_at)}</p>
        </div>
      )}

      <div className="grid gap-4 md:grid-cols-2">
        <div className="card p-4">
          <h3 className="mb-1">Assignment</h3>
          <p className="text-sm mb-1">Assigned to: <b>{d.assignee ?? "nobody"}</b></p>
          <form className="flex gap-2" onSubmit={(e) => { e.preventDefault(); guard(async () => { await api.assign(id, who.trim() || null); setWho(""); }); }}>
            <input aria-label="Assign to" placeholder="Name" maxLength={60} value={who} onChange={(e) => setWho(e.target.value)} />
            <Btn type="submit" variant="secondary">{who.trim() ? "Assign" : "Unassign"}</Btn>
          </form>

          <h3 className="mt-5 mb-1 pt-4 border-t border-line">Investigation notes</h3>
          <form className="grid gap-2" onSubmit={(e) => { e.preventDefault(); guard(async () => { await api.addNote(id, note); setNote(""); }); }}>
            <textarea aria-label="New note" rows={2} maxLength={3000} value={note} onChange={(e) => setNote(e.target.value)} placeholder="What did you check or decide?" />
            <div><Btn type="submit" variant="secondary" disabled={note.trim().length < 3}>Add note</Btn></div>
          </form>
          <ul className="mt-2 space-y-2">
            {notes.data?.length === 0 && <li className="text-sm">No notes yet.</li>}
            {notes.data?.map((n) => (
              <li key={n.id} className="border-l-4 border-l-sky bg-mist p-2 text-sm"><span className="text-xs">{n.author}, {fmtTime(n.created_at)}</span><br />{n.text}</li>
            ))}
          </ul>
        </div>

        <div className="card p-4">
          <h3 className="mb-2">Related incidents</h3>
          {rel.data?.length === 0 && <Empty>No other incident shares an indicator with this one.</Empty>}
          <ul className="space-y-2">
            {rel.data?.map((r) => (
              <li key={r.incident_id} className="p-2 text-sm border border-line border-l-4 border-l-clay lift">
                <Link to={`/incidents/${r.incident_id}`} className="font-medium">{r.incident_id} {r.title}</Link>{" "}
                <Badge kind={KIND[(r.severity[0].toUpperCase() + r.severity.slice(1)) as keyof typeof KIND] ?? "neutral"}>{r.severity}</Badge>
                <ul className="list-disc pl-5 mt-1">
                  {r.shared.map((s) => (
                    <li key={s.kind + s.value}>{s.kind} <span className="mono">{s.value}</span> <span className="text-xs">(here {s.evidence_here.join(", ")}; there {s.evidence_there.join(", ")})</span></li>
                  ))}
                </ul>
              </li>
            ))}
          </ul>
          {!!rel.data?.length && <p className="text-xs mt-1">A shared value is a lead, not proof of one campaign.</p>}
        </div>
      </div>

      <div className="card p-4 mt-4">
        <h3 className="mb-3">Timeline</h3>
        <ul className="tline text-sm max-h-80 overflow-auto pr-2">
          {tl.data?.map((e) => (
            <li key={e.seq}><span className="mono text-xs block">#{e.seq} {fmtTime(e.ts)}</span><b className="font-medium">{e.actor}</b>: {e.text}</li>
          ))}
        </ul>
      </div>
    </Section>
  );
}

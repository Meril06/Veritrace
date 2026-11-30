import { useEffect, useState } from "react";
import { Service } from "../api";
import { Btn } from "../motion";
import { fmtTime } from "../ui";

const detail = (d: Record<string, unknown>) =>
  Object.entries(d).filter(([, v]) => v !== null && typeof v !== "object").map(([k, v]) => `${k.replace(/_/g, " ")}: ${v}`).join(" · ");

/** Steps through the recorded events of a service. It re-reads the record; nothing is run again. */
export default function ReplayTab({ s }: { s: Service }) {
  const ev = s.events;
  const [i, setI] = useState(ev.length ? 1 : 0);
  const [playing, setPlaying] = useState(false);
  useEffect(() => {
    if (!playing) return;
    if (i >= ev.length) { setPlaying(false); return; }
    const t = setTimeout(() => setI((n) => Math.min(ev.length, n + 1)), 700);
    return () => clearTimeout(t);
  }, [playing, i, ev.length]);
  if (!ev.length) return <p>No events recorded yet.</p>;
  const shown = ev.slice(0, i);
  const cur = ev[i - 1];
  const tasks = new Set(shown.map((e) => e.task_id).filter(Boolean));
  const failures = shown.filter((e) => /fail|drift|escalat|waiv/.test(e.event)).length;
  return (
    <div className="space-y-3">
      <p className="text-xs">Replay of the recorded events. Nothing is run again. Step {i} of {ev.length}; {tasks.size} of {s.tasks.length} tasks touched so far; {failures} failure or disclosure events.</p>
      <div className="flex flex-wrap items-center gap-2">
        <Btn variant="secondary" onClick={() => { setPlaying(false); setI(1); }} disabled={i <= 1}>Start</Btn>
        <Btn variant="secondary" onClick={() => { setPlaying(false); setI((n) => Math.max(1, n - 1)); }} disabled={i <= 1}>Back</Btn>
        <Btn variant="primary" onClick={() => { if (i >= ev.length) setI(1); setPlaying((p) => !p); }}>{playing ? "Pause" : i >= ev.length ? "Play again" : "Play"}</Btn>
        <Btn variant="secondary" onClick={() => { setPlaying(false); setI((n) => Math.min(ev.length, n + 1)); }} disabled={i >= ev.length}>Next</Btn>
        <label htmlFor="rp" className="sr-only">Position in the replay</label>
        <input id="rp" type="range" min={1} max={ev.length} value={i} onChange={(e) => { setPlaying(false); setI(Number(e.target.value)); }} className="flex-1 min-w-[140px]" />
      </div>
      <div className="card p-3 border-l-4 border-l-blue" aria-live="polite">
        <div className="font-mono text-xs">#{cur.seq} · {fmtTime(cur.ts)}{cur.task_id ? ` · ${cur.task_id}` : ""}</div>
        <div className="font-serif text-lg">{cur.event.replace(/_/g, " ")}</div>
        <div className="text-xs">{detail(cur.detail)}</div>
      </div>
      <ol className="text-sm space-y-1" style={{ maxHeight: 280, overflow: "auto" }}>
        {shown.map((e) => (
          <li key={e.seq} className={e.seq === cur.seq ? "font-medium" : ""}>
            <span className="font-mono text-xs mr-2">{e.seq}</span>{e.event.replace(/_/g, " ")}{e.task_id && <span className="font-mono text-xs ml-2">{e.task_id}</span>}
          </li>
        ))}
      </ol>
    </div>
  );
}

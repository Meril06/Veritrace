/** Signature visuals. Tonal shapes in the Patchwork palette; every animation plays once. */
import { ReactNode } from "react";
import { CountUp } from "./motion";
import { ServiceTask } from "./api";

const C = { blue: "#8BD6B6", sky: "#5E9482", mist: "#2A2A28", clay: "#D97706", paper: "#1F201E", ink: "#E4E2DF" };

/* ---------- Gauge: a half-circle dial with four bands and a needle that sweeps once ---------- */
const polar = (cx: number, cy: number, r: number, deg: number) => {
  const a = (Math.PI * (180 - deg)) / 180; // 0 deg = left end, 180 deg = right end
  return [cx + r * Math.cos(a), cy - r * Math.sin(a)] as const;
};
const arc = (cx: number, cy: number, r: number, from: number, to: number) => {
  const [x1, y1] = polar(cx, cy, r, from);
  const [x2, y2] = polar(cx, cy, r, to);
  return `M ${x1} ${y1} A ${r} ${r} 0 0 1 ${x2} ${y2}`;
};

export function Gauge({ score, label, sub }: { score: number | null; label: string; sub?: ReactNode }) {
  const s = Math.max(0, Math.min(100, score ?? 0));
  const angle = (s / 100) * 180 - 90; // needle rotation from straight left (-90) to straight right (+90)
  const bands: [number, number, string][] = [[0, 25, "#065F46"], [25, 50, C.blue], [50, 75, C.clay], [75, 100, "#FFB4AB"]];
  return (
    <figure className="text-center" aria-label={score === null ? "No risk score yet" : `Risk score ${s} of 100, ${label}`}>
      <svg viewBox="-8 0 216 118" className="w-full max-w-[300px] mx-auto" role="img" aria-hidden="true">
        {bands.map(([a, b, col]) => (
          <path key={a} d={arc(100, 100, 78, (a / 100) * 180 + (a === 0 ? 0 : 1.2), (b / 100) * 180 - (b === 100 ? 0 : 1.2))}
            fill="none" stroke={col} strokeWidth={20} />
        ))}
        {[0, 25, 50, 75, 100].map((t) => {
          const [x, y] = polar(100, 100, 94, (t / 100) * 180);
          return <text key={t} x={x} y={y + 3} fontSize={8} textAnchor="middle" fill={C.ink}>{t}</text>;
        })}
        {score !== null && (
          <g className="gauge-needle" style={{ ["--a" as string]: `${angle}deg` }}>
            <polygon points="97,100 103,100 100,34" fill={C.ink} />
          </g>
        )}
        <circle cx={100} cy={100} r={9} fill={C.ink} />
        <circle cx={100} cy={100} r={3.5} fill={C.paper} />
      </svg>
      <div className="font-serif text-[40px] leading-none -mt-1">{score === null ? "n/a" : <CountUp value={s} duration={900} />}</div>
      <figcaption className="mt-1 font-medium">{label}</figcaption>
      {sub && <div className="text-xs mt-1">{sub}</div>}
    </figure>
  );
}

/* ---------- Chevron pipeline: the lifecycle stages as one connected arrow ---------- */
const STAGE_TONE: Record<string, string> = {
  new: "chev-sky", investigating: "chev-blue", awaiting_approval: "chev-clay", contained: "chev-blue", resolved: "chev-sky", closed: "chev-mist",
};
export function Chevrons({ data, labels }: { data: Record<string, number>; labels: Record<string, string> }) {
  return (
    <ol className="chevs" aria-label={Object.entries(data).map(([k, v]) => `${labels[k] ?? k}: ${v}`).join(", ")}>
      {Object.entries(data).map(([k, v], i) => (
        <li key={k} className={`chev ${STAGE_TONE[k] ?? "chev-mist"}`} style={{ ["--d" as string]: `${i * 80}ms` }}>
          <span className="chev-n"><CountUp value={v} /></span>
          <span className="chev-l">{labels[k] ?? k}</span>
        </li>
      ))}
    </ol>
  );
}

/* ---------- Evidence chain: stored records as linked cards, newest last ---------- */
export function EvidenceChain({ items }: { items: { id: string; name: string; sha256: string; state?: "verified" | "pending" | "failed" }[] }) {
  if (items.length === 0) return <p className="text-xs mt-3">No evidence stored yet, so there is no chain to show.</p>;
  return (
    <div className="mt-4 pt-3 border-t border-line">
      <div className="text-[11px] font-semibold uppercase tracking-[0.08em] text-blue mb-2">Evidence chain · {items.length} {items.length === 1 ? "record" : "records"}</div>
      <ol className="echain" aria-label="Stored evidence records">
        {items.map((e, i) => (
          <li key={e.id} className={`ec ${e.state === "failed" ? "ec-bad" : ""}`} style={{ ["--d" as string]: `${i * 90}ms` }}>
            <span className="ec-id">{e.id}</span>
            <span className="ec-name" title={e.name}>{e.name}</span>
            <span className="ec-hash">sha256 <span className="redact" tabIndex={0} title="Hover or focus to reveal">{e.sha256.slice(0, 8)}…</span></span>
            <span className="ec-state">{e.state === "failed" ? "Mismatch" : e.state === "verified" ? "Re-hashed OK" : "Stored"}</span>
          </li>
        ))}
      </ol>
    </div>
  );
}

/* ---------- Stamp: a short verdict, set once like a rubber stamp ---------- */
export function Stamp({ tone = "blue", children }: { tone?: "blue" | "clay" | "ink" | "sky"; children: ReactNode }) {
  return <span className={`stamp stamp-${tone}`}>{children}</span>;
}

/* ---------- Task track: one square per task of a service ---------- */
const TASK_CLASS: Record<string, string> = {
  completed: "tk-done", running: "tk-run", degraded: "tk-warn", failed: "tk-fail", pending: "tk-wait", skipped: "tk-skip",
  not_applicable: "tk-skip", deferred: "tk-wait",
};
export function TaskTrack({ tasks }: { tasks: ServiceTask[] }) {
  const done = tasks.filter((t) => t.status === "completed").length;
  const flagged = tasks.filter((t) => t.status === "degraded" || t.status === "failed").length;
  return (
    <div className="mt-4 pt-3 border-t border-line">
      <div className="flex flex-wrap items-baseline justify-between gap-2 mb-2">
        <div className="text-[11px] font-semibold uppercase tracking-[0.08em] text-blue">Task track · {done} of {tasks.length} finished{flagged ? ` · ${flagged} need attention` : ""}</div>
        <div className="text-[11px] flex gap-3">
          <span><i className="tk-key tk-done" />Finished</span><span><i className="tk-key tk-warn" />Degraded</span><span><i className="tk-key tk-wait" />Waiting</span>
        </div>
      </div>
      <ol className="track" aria-label="Service tasks">
        {tasks.map((t, i) => (
          <li key={t.id} className={`tk ${TASK_CLASS[t.status] ?? "tk-wait"}`} style={{ ["--d" as string]: `${i * 40}ms` }} title={`${t.id} ${t.name}: ${t.status.replace(/_/g, " ")}`}>
            <span>{t.id.replace("T-", "")}</span>
          </li>
        ))}
      </ol>
    </div>
  );
}

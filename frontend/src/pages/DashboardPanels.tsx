import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import { Chevrons, Gauge } from "../viz";
import { Badge, BadgeKind, Empty, ErrorBox, Loading, Section, TableWrap, fmtTime, statusLabel, useLoad } from "../ui";

const SEV: Record<string, BadgeKind> = { Low: "neutral", Medium: "inferred", High: "attention", Critical: "failed" };
const STATE: Record<string, BadgeKind> = { Available: "verified", Active: "verified", "Not connected": "neutral", "Not used": "neutral", "Not installed": "attention", Unavailable: "failed" };

const SEV_HEX: Record<string, string> = { Low: "bg-sky", Medium: "bg-blue", High: "bg-clay", Critical: "bg-err", "Not assessed": "bg-mist" };

/** One bar split by share, with a legend that carries the counts (colour is never the only cue). */
function Meter({ data, fills }: { data: Record<string, number>; fills: Record<string, string> }) {
  const total = Object.values(data).reduce((a, b) => a + b, 0);
  return (
    <div>
      <div className="meter" role="img" aria-label={Object.entries(data).map(([k, v]) => `${k}: ${v}`).join(", ")}>
        {total === 0 ? <span className="bg-mist w-full" /> : Object.entries(data).filter(([, v]) => v > 0).map(([k, v], i) => (
          <span key={k} className={fills[k] ?? "bg-blue"} style={{ width: `${(v / total) * 100}%`, animationDelay: `${i * 70}ms` }} />
        ))}
      </div>
      <ul className="legend">
        {Object.entries(data).map(([k, v]) => (
          <li key={k}><i className={fills[k] ?? "bg-blue"} />{k} <b>{v}</b></li>
        ))}
      </ul>
    </div>
  );
}

function Trend({ points }: { points: { ts: string; score: number; incident_id: string }[] }) {
  if (points.length === 0) return <Empty>No risk assessments yet. Run a service to see scores here.</Empty>;
  const W = 520, H = 140, P = 24;
  const x = (i: number) => P + (points.length === 1 ? (W - 2 * P) / 2 : (i * (W - 2 * P)) / (points.length - 1));
  const y = (s: number) => H - P - (s / 100) * (H - 2 * P);
  return (
    <svg viewBox={`0 0 ${W} ${H}`} className="w-full max-w-[560px]" role="img"
         aria-label={`Risk score of each assessment over time, from ${points[0].score} to ${points[points.length - 1].score}`}>
      {[0, 50, 100].map((g) => (
        <g key={g}>
          <line x1={P} x2={W - P} y1={y(g)} y2={y(g)} stroke="#3F4944" strokeWidth={1} />
          <text x={2} y={y(g) + 4} fontSize={10} fill="#E4E2DF">{g}</text>
        </g>
      ))}
      {points.length > 1 && (
        <polygon className="vt-fade" fill="#2A2A28" style={{ ["--d" as string]: "500ms" }}
          points={`${x(0)},${y(0)} ${points.map((p, i) => `${x(i)},${y(p.score)}`).join(" ")} ${x(points.length - 1)},${y(0)}`} />
      )}
      <polyline className="vt-draw" pathLength={1} fill="none" stroke="#8BD6B6" strokeWidth={2} points={points.map((p, i) => `${x(i)},${y(p.score)}`).join(" ")} />
      {points.map((p, i) => (
        <circle key={i} className="vt-fade" style={{ ["--d" as string]: `${400 + i * 40}ms` }} cx={x(i)} cy={y(p.score)} r={p.score >= 75 ? 5 : 3.5} fill={p.score >= 75 ? "#D97706" : "#8BD6B6"} stroke="#1F201E" strokeWidth={1.5}>
          <title>{`${p.incident_id}: ${p.score} at ${fmtTime(p.ts)}`}</title>
        </circle>
      ))}
    </svg>
  );
}

export default function DashboardPanels() {
  const d = useLoad(() => api.dashboard(), []);
  const [q, setQ] = useState("");
  const [st, setSt] = useState("all");
  const rows = useMemo(() => (d.data?.queue ?? []).filter((r) =>
    (st === "all" || r.status === st) && (r.title + r.id + (r.assignee ?? "")).toLowerCase().includes(q.toLowerCase())), [d.data, q, st]);

  if (d.loading && !d.data) return <Loading />;
  if (d.error) return <ErrorBox message={d.error} />;
  if (!d.data) return null;
  const v = d.data;
  const top = [...v.queue].filter((r) => r.score !== null).sort((a, b) => (b.score ?? 0) - (a.score ?? 0))[0];
  return (
    <>
      <div className="grid gap-4 lg:grid-cols-[320px_minmax(0,1fr)] mb-2 items-start">
        <Section title="Highest open risk">
          <div className="card p-4 border-t-4 border-t-clay">
            <Gauge score={top ? top.score : null} label={top ? `${top.severity ?? ""} risk`.trim() : "No assessment yet"}
              sub={top ? <><Link to={`/incidents/${top.id}`}>{top.id}</Link> {top.title}</> : "Run a service to see a score."} />
          </div>
        </Section>
        <div>
          <Section title="Incidents by lifecycle stage">
            <div className="card p-4">
              <Chevrons data={v.by_status} labels={Object.fromEntries(Object.keys(v.by_status).map((k) => [k, statusLabel(k)]))} />
              <p className="text-xs mt-3">{v.false_positives} classified as false positive. New incidents are on the left; closed ones on the right.</p>
            </div>
          </Section>
          <Section title="Threat statistics"><div className="card p-4"><Meter data={v.severity} fills={SEV_HEX} /><p className="text-xs mt-3">Assessed severity from each incident's latest risk assessment.</p></div></Section>
        </div>
      </div>

      <Section title="Risk trend">
        <div className="card p-4">
          <Trend points={v.risk_trend} />
          <p className="text-xs mt-1">Each point is one stored reasoning run (0 to 100). It shows scores over time, not a forecast.</p>
        </div>
      </Section>

      <Section title={`Investigation queue (${v.queue_total} active)`}>
        <div className="flex flex-wrap gap-2 mb-2">
          <input aria-label="Search the queue" placeholder="Search by title, ID or assignee" value={q} onChange={(e) => setQ(e.target.value)} className="!w-64" />
          <select aria-label="Filter by stage" value={st} onChange={(e) => setSt(e.target.value)} className="!w-auto">
            <option value="all">All stages</option>
            {["new", "investigating", "awaiting_approval", "contained"].map((s) => <option key={s} value={s}>{statusLabel(s)}</option>)}
          </select>
        </div>
        {rows.length === 0 ? <Empty>No active incident matches.</Empty> : (
          <TableWrap>
            <table>
              <thead><tr><th>Incident</th><th>Stage</th><th>Risk</th><th>Confidence</th><th>Assignee</th><th>Updated</th></tr></thead>
              <tbody>
                {rows.map((r) => (
                  <tr key={r.id}>
                    <td><Link to={`/incidents/${r.id}`}>{r.id}</Link> {r.title}</td>
                    <td><Badge kind="neutral">{statusLabel(r.status)}</Badge></td>
                    <td className="min-w-[150px]">{r.score === null ? "Not assessed" : (
                      <div className="flex items-center gap-2">
                        <div className="h-2.5 flex-1 bg-mist border border-line overflow-hidden"><div className={`vt-grow h-full ${r.score >= 75 ? "bg-err" : r.score >= 50 ? "bg-clay" : r.score >= 25 ? "bg-blue" : "bg-sky"}`} style={{ width: `${r.score}%` }} /></div>
                        <b className="w-7 text-right">{r.score}</b><Badge kind={SEV[r.severity ?? ""] ?? "neutral"}>{r.severity}</Badge>
                      </div>)}</td>
                    <td>{r.confidence ?? "n/a"}</td><td>{r.assignee ?? "nobody"}</td><td className="mono text-xs">{fmtTime(r.updated_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
        )}
      </Section>

      <div className="grid gap-4 md:grid-cols-2 mb-6">
        <Section title="Action centre">
          {v.pending_actions.length === 0 ? <Empty>No action is waiting for approval.</Empty> : (
            <ul className="space-y-2 text-sm">
              {v.pending_actions.map((a) => (
                <li key={a.incident_id + a.id} className="card p-3 border-l-4 border-l-clay"><Link to={`/incidents/${a.incident_id}/response`}>{a.incident_id} {a.id}</Link> {a.template.replace(/_/g, " ")} <span className="mono">{a.target}</span> <span className="text-xs">proposed by {a.proposed_by}</span></li>
              ))}
            </ul>
          )}
        </Section>
        <Section title="System status">
          <ul className="card divide-y divide-line text-sm">
            {v.system.map((s) => (
              <li key={s.name} className="p-2.5"><Badge kind={STATE[s.state] ?? "neutral"}>{s.state}</Badge> <b>{s.name}</b> <span className="text-xs">{s.note}</span></li>
            ))}
          </ul>
        </Section>
      </div>
    </>
  );
}

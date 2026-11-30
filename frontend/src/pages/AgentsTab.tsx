import { useState } from "react";
import { AgentCard, Service, api } from "../api";
import { Badge, BadgeKind, ErrorBox, Loading, TableWrap, fmtTime, useLoad } from "../ui";

const KIND: Record<string, BadgeKind> = {
  Completed: "verified",
  "Completed with fallback": "attention",
  Running: "inferred",
  "In progress": "inferred",
  "Waiting for a person": "attention",
  "Not started": "neutral",
  "Not needed for this case": "neutral",
  Skipped: "neutral",
  Failed: "failed",
  "Failed validation": "failed",
};

function Card({ a }: { a: AgentCard }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="card p-4">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium">{a.name}</span>
        <Badge kind={KIND[a.status] ?? "neutral"}>{a.status}</Badge>
        <span className="mono text-xs">{a.tasks.map((t) => t.id).join(", ")}</span>
      </div>
      <p className="text-sm mt-1">{a.role}</p>
      <ul className="text-sm mt-2 space-y-1">
        {a.tasks.map((t) => (
          <li key={t.id}>
            <b>{t.name}</b>: {t.status.replace("_", " ")}
            {t.attempts > 1 ? `, ${t.attempts} of ${t.max_attempts} attempts` : ""}
            {t.summary ? <span className="text-xs"> ({t.summary})</span> : null}
          </li>
        ))}
      </ul>
      {a.unavailable.length > 0 && (
        <div className="border-l-4 border-l-clay bg-clay-tint p-2 mt-2 text-sm">
          <b>Unavailable or limited:</b>
          <ul className="list-disc pl-5">{a.unavailable.map((u) => <li key={u}>{u}</li>)}</ul>
        </div>
      )}
      {a.validations && (
        <ul className="text-sm mt-2 space-y-1">
          {a.validations.map((v) => (
            <li key={v.check}><b>{v.result === "pass" ? "Pass" : v.result === "FAIL" ? "FAIL" : "Not applicable yet"}:</b> {v.check}. <span className="text-xs">{v.detail}</span></li>
          ))}
        </ul>
      )}
      <button className="underline text-blue text-sm mt-2" aria-expanded={open} onClick={() => setOpen(!open)}>
        {open ? "Hide" : "Show"} execution log ({a.log.length})
      </button>
      {open && (
        <TableWrap>
          <table>
            <thead><tr><th>#</th><th>Time</th><th>Event</th><th>Task</th></tr></thead>
            <tbody>
              {a.log.map((e) => (
                <tr key={e.seq}><td>{e.seq}</td><td className="mono text-xs">{fmtTime(e.ts)}</td><td>{e.event.replace(/_/g, " ")}</td><td>{e.task_id}</td></tr>
              ))}
              {a.log.length === 0 && <tr><td colSpan={4}>Nothing logged yet.</td></tr>}
            </tbody>
          </table>
        </TableWrap>
      )}
    </div>
  );
}

export default function AgentsTab({ s }: { s: Service }) {
  const v = useLoad(() => api.agents(s.id), [s.id, s.updated_at, s.events.length]);
  if (v.loading && !v.data) return <Loading />;
  if (v.error) return <ErrorBox message={v.error} />;
  if (!v.data) return null;
  return (
    <div className="space-y-3">
      <p className="text-sm">{v.data.note} The language-model analyst, when one is configured, is shown on the Case agent tab.</p>
      <div className="grid gap-3 md:grid-cols-2">{v.data.agents.map((a) => <Card key={a.id} a={a} />)}</div>
    </div>
  );
}

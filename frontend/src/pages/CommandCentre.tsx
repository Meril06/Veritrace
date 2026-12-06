import { Link } from "react-router-dom";
import { CountUp } from "../motion";
import { api } from "../api";
import { useAuth } from "../auth";
import DashboardPanels from "./DashboardPanels";
import { ScrollVelocity } from "../ui-kit/reactbits/ScrollVelocity";
import FirmPanel from "./FirmPanel";
import { Clock } from "./Regulatory";
import { STATUS_KIND, STATUS_LABEL } from "./ServiceDetail";
import {
  Badge,
  Empty,
  ErrorBox,
  Loading,
  HealthStrip,
  Section,
  TableWrap,
  fmtTime,
  severityBadge,
  statusLabel,
  useLoad,
} from "../ui";

function describe(type: string, detail: Record<string, unknown>): string {
  const name = (detail.filename as string) || "";
  switch (type) {
    case "incident_created":
      return `Incident opened: ${detail.title}`;
    case "evidence_accepted":
      return `${detail.evidence_id} accepted (${name})`;
    case "evidence_duplicate":
      return `${name} skipped, duplicate of ${detail.duplicate_of}`;
    case "evidence_quarantined":
      return `${name} quarantined: ${detail.reason}`;
    case "evidence_rejected":
      return `${name} rejected: ${detail.reason}`;
    case "evidence_integrity_checked":
      return `Integrity re-check: ${detail.checked} checked, ${(detail.failed as string[]).length} failed`;
    case "analysis_completed":
      return `Analysis run: ${detail.findings} findings, ${detail.correlations} correlations`;
    case "status_changed":
      return `Status changed from ${statusLabel(String(detail.from))} to ${statusLabel(String(detail.to))}`;
    default:
      return type.replace(/_/g, " ");
  }
}

const LANES = [
  { id: "agents", title: "Agents are on it", sub: "No person needed", cls: "lane-blue", st: ["received", "accepted", "in_progress"] },
  { id: "person", title: "Needs a person", sub: "A decision is waiting", cls: "lane-clay", st: ["awaiting_approval", "blocked", "failed", "partially_completed"] },
  { id: "customer", title: "Waiting on the customer", sub: "More evidence requested", cls: "lane-sky", st: ["awaiting_evidence"] },
  { id: "done", title: "Done", sub: "Report delivered", cls: "lane-mist", st: ["completed", "completed_with_unresolved_risks"] },
] as const;

type Svc = { id: string; service_name: string; customer: string; status: string; tasks_done: number; tasks_total: number; updated_at: string };

function Floor({ stats, services, org, loading }: { stats?: { pending_approvals: number; services_awaiting_approval: number; incidents_open: number; evidence_total: number } | null;
  services: Svc[]; org: string; loading: boolean }) {
  const wait = (stats?.pending_approvals ?? 0) + (stats?.services_awaiting_approval ?? 0);
  return (
    <section className="mb-6" aria-label="The firm floor">
      <div className="floor-head vt-rise">
        <div>
          <div className="floor-org">{org} workspace</div>
          <h1 className="floor-title">
            {loading && !stats ? "Loading the floor" : wait ? <><span className="floor-num">{wait}</span> {wait === 1 ? "decision is" : "decisions are"} waiting for a person.</> : "Nothing is waiting for a person."}
          </h1>
          <p className="floor-sub">Agents run the cases. Everything below is where each case stands right now.</p>
        </div>
        <div className="floor-actions">
          <Link to="/intake" className="btn btn-primary no-underline">New incident</Link>
          <Link to="/services" className="btn btn-secondary no-underline">Request a service</Link>
        </div>
      </div>
      <div className="lanes">
        {LANES.map((l, i) => {
          const rows = services.filter((v) => (l.st as readonly string[]).includes(v.status));
          const shown = rows.slice(0, l.id === "done" ? 4 : 6);
          return (
            <div key={l.id} className={`lane ${l.cls} vt-rise`} style={{ ["--d" as string]: `${i * 70}ms` }}>
              <div className="lane-head">
                <div><div className="lane-title">{l.title}</div><div className="lane-sub">{l.sub}</div></div>
                <div className="lane-count"><CountUp value={rows.length} duration={700} /></div>
              </div>
              {shown.length === 0 && <div className="lane-empty">Nothing here.</div>}
              {shown.map((v) => (
                <Link key={v.id} to={`/services/${v.id}`} className="lane-card">
                  <div className="flex justify-between gap-2"><span className="mono">{v.id}</span><span className="text-xs">{v.tasks_done}/{v.tasks_total}</span></div>
                  <div className="lane-card-name">{v.customer}</div>
                  <div className="text-xs">{v.service_name}</div>
                  <div className="lane-bar"><span style={{ width: `${v.tasks_total ? (100 * v.tasks_done) / v.tasks_total : 0}%` }} /></div>
                </Link>
              ))}
              {rows.length > shown.length && <Link to="/services" className="lane-more">+{rows.length - shown.length} more</Link>}
            </div>
          );
        })}
      </div>
    </section>
  );
}

export default function CommandCentre() {
  const { user } = useAuth();
  const stats = useLoad(api.stats);
  const incidents = useLoad(api.incidents);
  const services = useLoad(api.services);
  const activity = useLoad(() => api.activity(12));
  const regClocks = useLoad(api.regClocks);

  return (
    <div>
      <Floor stats={stats.data} services={services.data ?? []} org={user?.org ?? "default"} loading={services.loading} />

      {stats.error && <ErrorBox message={stats.error} />}
      <HealthStrip items={[
        { label: "Waiting for evidence", value: stats.data?.services_awaiting_evidence ?? "–" },
        { label: "Findings recorded", value: stats.data?.findings_total ?? "–" },
        { label: "Unresolved findings", value: stats.data?.unresolved_findings ?? "–" },
        { label: "Blocking QA issues", value: stats.data?.qa_issues ?? "–", warn: true },
        { label: "Integrity alerts", value: stats.data?.integrity_alerts ?? "–", warn: true },
        { label: "Quarantined files", value: stats.data?.quarantined_total ?? "–" },
      ]} />
      <div className="marquee-strip mb-8" aria-label="What the firm guarantees">
        <ScrollVelocity velocity={40} numCopies={4} className="chip-txt"
          texts={["Evidence hashed on arrival  ·  Every claim cites a record  ·  A different person approves  ·  CERT-In 6 hours  ·  DPDP 72 hours  ·  Nothing sent to a regulator  ·  Verified before done  ·  Honest limits in every report  ·  "]} />
      </div>
      <FirmPanel />
      {(regClocks.data?.length ?? 0) > 0 && (
        <Section title="Legal clocks running">
          <p className="text-sm mb-2">Reports the firm still owes a regulator, soonest deadline first.</p>
          <div className="grid gap-2">
            {regClocks.data!.map((c) => (
              <div key={`${c.incident_id}-${c.kind}`}>
                <Link to={`/incidents/${c.incident_id}/investigation`} className="mono text-xs">{c.incident_id} {c.title}</Link>
                <Clock c={c} compact />
              </div>
            ))}
          </div>
        </Section>
      )}
      <DashboardPanels />

      <Section title="Services">
        {services.error && <ErrorBox message={services.error} />}
        {services.data && services.data.length === 0 && (
          <Empty>
            No services yet. <Link to="/services">Request one.</Link>
          </Empty>
        )}
        {services.data && services.data.length > 0 && (
          <TableWrap>
            <table>
              <thead>
                <tr><th>ID</th><th>Service</th><th>Customer</th><th>Status</th><th>Tasks</th><th>Updated</th></tr>
              </thead>
              <tbody>
                {services.data.map((v) => (
                  <tr key={v.id}>
                    <td className="mono"><Link to={`/services/${v.id}`}>{v.id}</Link></td>
                    <td>{v.service_name}</td>
                    <td>{v.customer}</td>
                    <td><Badge kind={STATUS_KIND[v.status]}>{STATUS_LABEL[v.status]}</Badge></td>
                    <td>{v.tasks_done} of {v.tasks_total}</td>
                    <td className="mono">{fmtTime(v.updated_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
        )}
      </Section>

      <Section title="Incidents">
        {incidents.loading && <Loading />}
        {incidents.error && <ErrorBox message={incidents.error} />}
        {incidents.data && incidents.data.length === 0 && (
          <Empty>
            No incidents yet. <Link to="/intake">Create the first one.</Link>
          </Empty>
        )}
        {incidents.data && incidents.data.length > 0 && (
          <TableWrap>
            <table>
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Title</th>
                  <th>Category</th>
                  <th>Severity</th>
                  <th>Status</th>
                  <th>Evidence</th>
                  <th>Quarantined</th>
                  <th>Created</th>
                </tr>
              </thead>
              <tbody>
                {incidents.data.map((i) => (
                  <tr key={i.id}>
                    <td className="mono">
                      <Link to={`/incidents/${i.id}`}>{i.id}</Link>
                    </td>
                    <td>{i.title}</td>
                    <td>{i.category}</td>
                    <td>{severityBadge(i.severity)}</td>
                    <td>
                      <Badge kind="neutral">{statusLabel(i.status)}</Badge>
                    </td>
                    <td>{i.evidence_count}</td>
                    <td>{i.quarantine_count}</td>
                    <td className="mono">{fmtTime(i.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
        )}
      </Section>

      <Section title="Recent activity">
        {activity.loading && <Loading />}
        {activity.error && <ErrorBox message={activity.error} />}
        {activity.data && activity.data.length === 0 && <Empty>No activity yet.</Empty>}
        {activity.data && activity.data.length > 0 && (
          <TableWrap>
            <table>
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Incident</th>
                  <th>Event</th>
                </tr>
              </thead>
              <tbody>
                {activity.data.map((a) => (
                  <tr key={`${a.incident_id}-${a.seq}`}>
                    <td className="mono whitespace-nowrap">{fmtTime(a.ts)}</td>
                    <td className="mono">
                      <Link to={`/incidents/${a.incident_id}`}>{a.incident_id}</Link>
                    </td>
                    <td>{describe(a.event_type, a.detail)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
        )}
      </Section>
    </div>
  );
}

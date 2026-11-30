import { useState } from "react";
import { AnalysisSummary, Correlation, Finding, Observation, api } from "../api";
import { AnimatePresence, Btn, FadeRow, Row, TabPanel, Tabs, useNewIds } from "../motion";
import {
  Badge,
  Empty,
  ErrorBox,
  Loading,
  Section,
  TableWrap,
  basisBadge,
  findingSeverity,
  fmtTime,
  useLoad,
} from "../ui";

type Tab = "findings" | "correlations" | "observations" | "runs";

const LINK_LABEL = { direct: "Direct", contextual: "Contextual", temporal: "Temporal" } as const;

function FindingsTable({ items, fresh }: { items: Finding[]; fresh: Set<string> }) {
  const [open, setOpen] = useState<string | null>(null);
  return (
    <TableWrap>
      <table>
        <thead>
          <tr>
            <th>Severity</th>
            <th>Finding</th>
            <th>Rule</th>
            <th>Evidence</th>
            <th>Basis</th>
          </tr>
        </thead>
        <tbody>
          {items.map((f) => (
            <FindingRows key={f.id} f={f} fresh={fresh.has(f.id)} open={open === f.id}
              toggle={() => setOpen(open === f.id ? null : f.id)} />
          ))}
        </tbody>
      </table>
    </TableWrap>
  );
}

function FindingRows({ f, fresh, open, toggle }: { f: Finding; fresh: boolean; open: boolean; toggle: () => void }) {
  return (
    <>
      <Row fresh={fresh}>
        <td>{findingSeverity(f.severity)}</td>
        <td>
          <button className="text-left text-blue underline" aria-expanded={open} onClick={toggle}>
            {f.title}
          </button>
        </td>
        <td className="mono">{f.rule_id}</td>
        <td className="mono">{f.evidence_ids.join(", ")}</td>
        <td>{basisBadge(f.classification)}</td>
      </Row>
      <AnimatePresence initial={false}>
        {open && (
          <FadeRow key={`${f.id}-detail`}>
            <td colSpan={5} className="bg-mist">
              <p className="mb-2">{f.description}</p>
              <p className="text-xs">
                <span className="font-medium">{f.id}</span> · Evidence:{" "}
                <span className="mono">{f.evidence_ids.join(", ")}</span> · Observations:{" "}
                <span className="mono">{f.observation_ids.length ? f.observation_ids.join(", ") : "none"}</span>
              </p>
            </td>
          </FadeRow>
        )}
      </AnimatePresence>
    </>
  );
}

function CorrelationsTable({ items, fresh }: { items: Correlation[]; fresh: Set<string> }) {
  return (
    <TableWrap>
      <table>
        <thead>
          <tr>
            <th>ID</th>
            <th>Type</th>
            <th>Basis</th>
            <th>Evidence</th>
            <th>Link</th>
            <th>Why</th>
          </tr>
        </thead>
        <tbody>
          {items.map((c) => (
            <Row key={c.id} fresh={fresh.has(c.id)}>
              <td className="mono">{c.id}</td>
              <td>{LINK_LABEL[c.link_type]}</td>
              <td>{basisBadge(c.classification)}</td>
              <td className="mono whitespace-nowrap">
                {c.evidence_a} ↔ {c.evidence_b}
              </td>
              <td className="mono">{c.link_key}</td>
              <td>{c.explanation}</td>
            </Row>
          ))}
        </tbody>
      </table>
    </TableWrap>
  );
}

function ObservationsTable({ items }: { items: Observation[] }) {
  return (
    <TableWrap>
      <table>
        <thead>
          <tr>
            <th>ID</th>
            <th>Evidence</th>
            <th>Kind</th>
            <th>Value</th>
            <th>Time</th>
          </tr>
        </thead>
        <tbody>
          {items.map((o) => (
            <tr key={o.id}>
              <td className="mono">{o.id}</td>
              <td className="mono">{o.evidence_id}</td>
              <td>{o.kind.replace(/_/g, " ")}</td>
              <td className="mono break-all">{o.value}</td>
              <td className="mono whitespace-nowrap">{o.ts ? fmtTime(o.ts) : "–"}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </TableWrap>
  );
}

export default function AnalysisPanel({
  incidentId,
  evidenceCount,
  pendingCount,
  onChanged,
}: {
  incidentId: string;
  evidenceCount: number;
  pendingCount: number;
  onChanged: () => void;
}) {
  const [tab, setTab] = useState<Tab>("findings");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [summary, setSummary] = useState<AnalysisSummary | null>(null);

  const findings = useLoad(() => api.findings(incidentId), [incidentId]);
  const correlations = useLoad(() => api.correlations(incidentId), [incidentId]);
  const observations = useLoad(() => api.observations(incidentId), [incidentId]);
  const runs = useLoad(() => api.analysisRuns(incidentId), [incidentId]);

  const freshFindings = useNewIds(findings.data?.map((f) => f.id) ?? [], findings.data !== null);
  const freshLinks = useNewIds(correlations.data?.map((c) => c.id) ?? [], correlations.data !== null);

  async function run() {
    setBusy(true);
    setError(null);
    try {
      setSummary(await api.analyze(incidentId));
      findings.reload();
      correlations.reload();
      observations.reload();
      runs.reload();
      onChanged();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const facts = (observations.data ?? []).filter((o) => o.kind === "analysis_note");
  const obsRows = (observations.data ?? []).filter((o) => o.kind !== "analysis_note");
  const yara = facts
    .map((o) => (o.detail.file as { yara?: { available: boolean; note: string } } | undefined)?.yara)
    .find(Boolean);
  // Every successfully analysed evidence item leaves an analysis note, so this is true after any run.
  const hasRun = summary !== null || facts.length > 0 || (findings.data?.length ?? 0) > 0;

  const tabs: { id: Tab; label: string }[] = [
    { id: "findings", label: `Findings (${findings.data?.length ?? 0})` },
    { id: "correlations", label: `Correlations (${correlations.data?.length ?? 0})` },
    { id: "observations", label: `Observations (${obsRows.length})` },
    { id: "runs", label: `Analyzer runs (${runs.data?.length ?? 0})` },
  ];

  return (
    <Section
      title="Analysis"
      action={
        <Btn variant="primary" onClick={run} disabled={busy || evidenceCount === 0}>
          {busy ? "Running..." : hasRun ? "Re-run analysis" : "Run analysis"}
        </Btn>
      }
    >
      <p className="mb-3">
        Deterministic rules read each stored file as text and record what is there. No language model is used
        in this step, and nothing is executed or visited.
      </p>
      {error && <ErrorBox message={error} />}
      {pendingCount > 0 && evidenceCount > 0 && !summary && (
        <p className="mb-3">
          <Badge kind="unverified">Pending</Badge> {pendingCount} evidence item(s) not analysed yet.
        </p>
      )}
      {summary && (
        <p className="mb-3">
          <Badge kind="verified" pop>
            Done
          </Badge>{" "}
          {summary.evidence_analyzed} analysed, {summary.evidence_failed} failed ·{" "}
          {summary.observations} observations · {summary.findings} findings (high{" "}
          {summary.findings_by_severity.high}, medium {summary.findings_by_severity.medium}, low{" "}
          {summary.findings_by_severity.low}, info {summary.findings_by_severity.info}) ·{" "}
          {summary.correlations} correlations
        </p>
      )}
      {yara && (
        <p className="text-xs mb-3">
          YARA: {yara.available ? "active" : "not active"} ({yara.note}).
        </p>
      )}

      {(findings.loading && !findings.data) ? (
        <Loading />
      ) : (
        <>
          <Tabs tabs={tabs} active={tab} onChange={setTab} group={`analysis-${incidentId}`} />
          <TabPanel id={tab}>
            {tab === "findings" &&
              (findings.data && findings.data.length > 0 ? (
                <FindingsTable items={findings.data} fresh={freshFindings} />
              ) : (
                <Empty>
                  {hasRun
                    ? "No findings. A lack of findings is not proof that nothing happened."
                    : "Analysis has not been run for this incident."}
                </Empty>
              ))}
            {tab === "correlations" &&
              (correlations.data && correlations.data.length > 0 ? (
                <>
                  <p className="mb-3 text-xs">
                    Direct links are observed: the same indicator is in both records. Contextual and temporal
                    links are inferred and need review.
                  </p>
                  <CorrelationsTable items={correlations.data} fresh={freshLinks} />
                </>
              ) : (
                <Empty>No correlations. Evidence items share no indicator or identity.</Empty>
              ))}
            {tab === "observations" &&
              (obsRows.length > 0 ? <ObservationsTable items={obsRows} /> : <Empty>No observations recorded.</Empty>)}
            {tab === "runs" &&
              (runs.data && runs.data.length > 0 ? (
                <TableWrap>
                  <table>
                    <thead>
                      <tr><th>Run</th><th>Evidence</th><th>Analyzer</th><th>Status</th><th>Observations</th><th>Warnings and errors</th></tr>
                    </thead>
                    <tbody>
                      {runs.data.map((r) => (
                        <tr key={r.analysis_id}>
                          <td className="mono">{r.analysis_id}</td>
                          <td className="mono">{r.evidence_id}</td>
                          <td>{r.analyzer} <span className="mono text-xs">v{r.analyzer_version}</span></td>
                          <td>
                            <Badge kind={r.status === "completed" ? "verified" : r.status === "failed" ? "failed" : "attention"}>
                              {r.status === "completed_with_fallback" ? "Fallback used" : r.status[0].toUpperCase() + r.status.slice(1)}
                            </Badge>
                          </td>
                          <td>{r.observations}</td>
                          <td className="text-xs">{[...r.errors, ...r.warnings].join(" · ") || "None"}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </TableWrap>
              ) : (
                <Empty>No analyzer runs recorded yet.</Empty>
              ))}
          </TabPanel>
        </>
      )}
    </Section>
  );
}

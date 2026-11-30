import { useState } from "react";
import { api, BenchRun } from "../api";
import { Btn, CountUp } from "../motion";
import { Badge, Empty, ErrorBox, Loading, Section, TableWrap, fmtTime, useLoad, Hero } from "../ui";
import { STATUS_LABEL } from "./ServiceDetail";

const pct = (v: number | null) => (v === null ? "n/a" : `${(v * 100).toFixed(0)}%`);

export default function Evaluation() {
  const latest = useLoad(() => api.benchLatest(), []);
  const runs = useLoad(() => api.benchRuns(), []);
  const [fresh, setFresh] = useState<BenchRun | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const run = fresh ?? latest.data ?? null;

  async function start() {
    setBusy(true);
    setError(null);
    try {
      setFresh(await api.runBenchmark());
      runs.reload();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      <Hero kicker="Prove it" title="Evaluation"
        line="A small benchmark of synthetic cases run through the real service, scored against answers written in advance. Results are measured, not estimated, and failures are listed with the successes."
        actions={<Btn variant="paper" onClick={start} disabled={busy}>{busy ? "Running the cases" : "Run the benchmark"}</Btn>} />
      {error && <ErrorBox message={error} />}
      {latest.loading && !run && <Loading />}
      {!run && !latest.loading && <Empty>No benchmark has been run yet. Run it to measure the six cases.</Empty>}
      {run && (
        <>
          <div className="card p-4 text-sm">
            <b>{run.id}</b> run {fmtTime(run.ts)}. Sample size: <b>{run.sample_size} cases</b>, {run.seconds}s. Benchmark data lives in a
            separate temporary store and never touches your incidents.
          </div>

          <Section title="Measured results">
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
              {Object.entries(run.summary).map(([k, m], i) => (
                <div key={k} className={`card p-4 lift vt-rise border-t-4 ${m.lower_is_better ? "border-t-clay" : "border-t-blue"}`} style={{ ["--d" as string]: `${i * 50}ms` }}>
                  <div className="flex items-baseline justify-between gap-2">
                    <div className="font-medium">{m.name}</div>
                    {m.lower_is_better && <span className="text-xs">lower is better</span>}
                  </div>
                  <div className="font-serif text-[34px] leading-none mt-2">
                    {m.value === null ? "n/a" : <><CountUp value={Math.round(m.value * 100)} />%</>}
                  </div>
                  <div className="h-2.5 bg-mist border border-line mt-3 overflow-hidden" role="img" aria-label={pct(m.value)}>
                    <div className={`vt-grow h-full ${m.lower_is_better ? "bg-clay" : "bg-blue"}`} style={{ width: `${(m.value ?? 0) * 100}%`, ["--d" as string]: `${200 + i * 50}ms` }} />
                  </div>
                  <div className="text-xs mt-2 font-medium">{m.denominator ? `${m.numerator} of ${m.denominator}` : "no cases applied"} · applies to {m.cases} of {run.sample_size} cases</div>
                  <p className="text-xs mt-1">{m.definition}</p>
                </div>
              ))}
            </div>
          </Section>

          <Section title="Cases">
            <TableWrap>
              <table>
                <thead><tr><th>Case</th><th>Service outcome</th><th>Checks</th><th>Detail</th></tr></thead>
                <tbody>
                  {run.cases.map((c) => {
                    const failed = c.checks.filter((x) => !x.passed).length;
                    return (
                      <tr key={c.case}>
                        <td className="font-medium">{c.case} {c.name}</td>
                        <td><Badge kind="neutral">{(STATUS_LABEL as Record<string, string>)[c.status] ?? c.status}</Badge></td>
                        <td>{c.checks.length ? (failed ? `${failed} of ${c.checks.length} failed` : `${c.checks.length} passed`) : "none specific"}</td>
                        <td>
                          <button className="underline text-blue" onClick={() => setOpen(open === c.case ? null : c.case)} aria-expanded={open === c.case}>
                            {open === c.case ? "Hide" : "Show"} per-metric detail
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </TableWrap>
            {run.cases.filter((c) => c.case === open).map((c) => (
              <div key={c.case} className="card p-4 mt-3 text-sm space-y-3">
                <div className="font-medium">{c.case} {c.name}: service record {c.service_id} (kept only in the benchmark's temporary store, so it has no page here)</div>
                {c.checks.length > 0 && (
                  <ul className="list-disc pl-5">
                    {c.checks.map((x) => <li key={x.name}>{x.passed ? "Passed" : "FAILED"}: {x.name} ({x.detail})</li>)}
                  </ul>
                )}
                <TableWrap>
                  <table>
                    <thead><tr><th>Metric</th><th>Count</th><th>What happened</th></tr></thead>
                    <tbody>
                      {Object.entries(c.metrics).map(([k, m]) => (
                        <tr key={k}>
                          <td>{run.summary[k]?.name ?? k}</td>
                          <td>{m.denominator ? `${m.numerator} of ${m.denominator}` : "n/a"}</td>
                          <td className="text-sm">{m.detail}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </TableWrap>
              </div>
            ))}
          </Section>

          <Section title="Where it fell short">
            <ul className="list-disc pl-5 text-sm space-y-1">
              {Object.entries(run.summary)
                .filter(([, m]) => m.denominator > 0 && (m.lower_is_better ? m.numerator > 0 : m.numerator < m.denominator))
                .map(([k, m]) => (
                  <li key={k}><b>{m.name}</b>: {m.numerator} of {m.denominator}. {run.cases.flatMap((c) => (c.metrics[k] && (m.lower_is_better ? c.metrics[k].numerator > 0 : c.metrics[k].numerator < c.metrics[k].denominator) ? [`${c.case}: ${c.metrics[k].detail.split('; ').filter((s) => k !== 'verification_accuracy' || s.includes('expected')).join('; ').split('Quality gate')[0]}`] : [])).join(" ")}</li>
                ))}
              {run.cases.flatMap((c) => c.checks.filter((x) => !x.passed).map((x) => <li key={c.case + x.name}><b>{c.case}</b>: check failed, {x.name}.</li>))}
            </ul>
          </Section>

          <Section title="Capability coverage by stage">
            <p className="text-sm mb-2">
              Which measurements exist at each stage. All figures come from the same runs, so the table shows when a capability first
              becomes measurable. It does not show accuracy improving from stage to stage.
            </p>
            <TableWrap>
              <table>
                <thead><tr><th>Stage</th><th>Measurable</th><th>Not yet produced</th></tr></thead>
                <tbody>
                  {run.ablation.map((a) => (
                    <tr key={a.stage}>
                      <td className="font-medium">{a.stage}</td>
                      <td className="text-sm">{a.measurable.map((k) => run.summary[k]?.name).join(", ")}</td>
                      <td className="text-sm">{a.not_produced.length ? a.not_produced.map((k) => run.summary[k]?.name).join(", ") : "None"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </TableWrap>
          </Section>

          <Section title="Limitations of this evaluation">
            <ul className="list-disc pl-5 text-sm space-y-1">{run.limitations.map((l) => <li key={l}>{l}</li>)}</ul>
          </Section>
        </>
      )}

      <Section title="Run history">
        {runs.data && runs.data.length === 0 && <Empty>No runs recorded.</Empty>}
        {runs.data && runs.data.length > 0 && (
          <TableWrap>
            <table>
              <thead><tr><th>Run</th><th>Time</th><th>Cases</th><th>Duration</th><th></th></tr></thead>
              <tbody>
                {runs.data.map((r) => (
                  <tr key={r.id}>
                    <td>{r.id}</td><td>{fmtTime(r.ts)}</td><td>{r.sample_size}</td><td>{r.seconds}s</td>
                    <td><button className="underline text-blue" onClick={async () => setFresh(await api.benchRun(r.id))}>View</button></td>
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

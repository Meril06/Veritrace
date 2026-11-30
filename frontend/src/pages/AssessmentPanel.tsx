import { Assessment } from "../api";
import { TableWrap } from "../ui";
import { Gauge, Stamp } from "../viz";


export default function AssessmentPanel({ a }: { a: Assessment }) {
  return (
    <div className="space-y-5">
      <div className="grid gap-4 md:grid-cols-[1.25fr_1fr_1fr_1fr]">
        <div className="card p-4 border-t-4 border-t-blue">
          <Gauge score={a.score} label={`${a.severity} risk`} sub="Transparent rule-based score, 0 to 100" />
        </div>
        <div className="card p-4">
          <Stamp tone={a.severity === "Critical" ? "ink" : a.severity === "High" ? "clay" : a.severity === "Medium" ? "blue" : "sky"}>{a.severity}</Stamp>
          <div className="font-medium mt-3">Assessed severity</div>
          <div className="text-xs mt-1">Bands: {Object.entries(a.scoring.severity_bands).map(([k, v]) => `${k} ${v}`).join(", ")}</div>
        </div>
        <div className="card p-4">
          <Stamp tone={a.confidence === "High" ? "blue" : a.confidence === "Low" ? "clay" : "sky"}>{a.confidence}</Stamp>
          <div className="font-medium mt-3">Confidence</div>
          <div className="text-xs mt-1">
            {a.confidence_inputs.source_types.length} source type(s), {a.confidence_inputs.blocking_gaps} blocking gap(s),{" "}
            {a.confidence_inputs.contradictions} contradiction(s)
            {a.confidence_inputs.fallback_parser ? ", fallback parser used" : ""}.
          </div>
        </div>
        <div className="card p-4">
          <div className="font-medium">{a.verdict}</div>
          <div className="text-sm mt-1">{a.classification}</div>
        </div>
      </div>
      {a.floor_applied && <p className="text-sm border-l-4 border-l-clay bg-clay-tint p-2">The factors add up to less than 25, but the malicious-chain hypothesis is supported, so the score was raised to 25.</p>}
      <p className="text-sm">{a.scoring.note} {a.method} {a.brand_note}</p>

      <div>
        <h3 className="font-medium mb-2">How the score was built</h3>
        <TableWrap>
          <table>
            <thead><tr><th>Factor</th><th>Points</th><th>Evidence</th></tr></thead>
            <tbody>
              {a.factors.length === 0 && <tr><td colSpan={3}>No scoring factor applied. The score is 0.</td></tr>}
              {a.factors.map((f, i) => (
                <tr key={i}>
                  <td>{f.label} <span className="mono text-xs">{f.rule_id}</span></td>
                  <td>{f.points > 0 ? `+${f.points}` : f.points}</td>
                  <td className="mono text-xs">{[...f.evidence_ids, ...f.finding_ids].join(", ") || "none"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableWrap>
        <p className="text-xs mt-1">Confidence rule: {a.scoring.confidence_rule}</p>
      </div>

      {a.brand_matches.length > 0 && (
        <div className="card p-4 border-l-4 border-l-clay">
          <div className="font-medium mb-1">Possible brand impersonation</div>
          <ul className="list-disc pl-5 text-sm">
            {a.brand_matches.map((b) => <li key={b.host}>{b.reason} <span className="mono text-xs">{b.evidence_ids.join(", ")}</span></li>)}
          </ul>
        </div>
      )}

      <div className="grid gap-4 md:grid-cols-2">
        <div>
          <h3 className="font-medium mb-1">Signals for a threat</h3>
          {a.positive_signals.length === 0 ? <p className="text-sm">None recorded.</p> : (
            <ul className="list-disc pl-5 text-sm">{a.positive_signals.map((s, i) => <li key={i}>{s.label} <span className="mono text-xs">{s.evidence_ids.join(", ")}</span></li>)}</ul>
          )}
        </div>
        <div>
          <h3 className="font-medium mb-1">Signals against a threat</h3>
          {a.negative_signals.length === 0 ? <p className="text-sm">None recorded.</p> : (
            <ul className="list-disc pl-5 text-sm">{a.negative_signals.map((s, i) => <li key={i}>{s.label} <span className="mono text-xs">{s.evidence_ids.join(", ")}</span></li>)}</ul>
          )}
        </div>
      </div>

      <div>
        <h3 className="font-medium mb-1">Missing evidence</h3>
        <ul className="list-disc pl-5 text-sm">
          {a.missing_evidence.map((m, i) => (
            <li key={i}><b>{m.gap}.</b> {m.recommended_evidence}{m.blocks_completion ? " (blocks completion)" : ""}</li>
          ))}
        </ul>
      </div>

      <div>
        <h3 className="font-medium mb-1">Recommended next steps</h3>
        <ol className="list-decimal pl-5 text-sm">{a.next_steps.map((s, i) => <li key={i}>{s}</li>)}</ol>
      </div>
    </div>
  );
}

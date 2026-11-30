import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { api, SimScenario } from "../api";
import { Btn } from "../motion";
import { Badge, BadgeKind, ErrorBox, Loading, useLoad, Hero } from "../ui";

const DIFF: Record<SimScenario["difficulty"], BadgeKind> = { Easy: "neutral", Medium: "inferred", Hard: "attention" };
// each difficulty has its own colour edge: Easy sky, Medium blue, Hard clay
const EDGE: Record<SimScenario["difficulty"], string> = { Easy: "border-t-sky", Medium: "border-t-blue", Hard: "border-t-clay" };

export default function Lab() {
  const nav = useNavigate();
  const list = useLoad(() => api.simScenarios(), []);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function run(id: string, mode: "guided" | "autopilot") {
    setBusy(id + mode);
    setError(null);
    try {
      const r = await api.runScenario(id, mode);
      nav(`/services/${r.service_id}`);
    } catch (e) {
      setError((e as Error).message);
      setBusy(null);
    }
  }

  return (
    <div className="space-y-5">
      <div>
        <Hero kicker="Prove it" title="Simulation Lab" line={<>Repeatable scenarios with synthetic evidence. {list.data?.label} Each run is a real service run, so every score,
          finding and report comes from the same engine as a normal request.</>} />
        <div className="card p-3 mt-3 text-sm max-w-[860px] border-l-4 border-l-sky">
          <b>Guided</b> stops where a person is needed, so you make the decisions. <b>Autopilot</b> plays the people for you:
          it continues without missing evidence with a written reason and approves as "simlab-approver (simulation)". Both are
          recorded as simulation in the audit trail. Autopilot cannot get past a rule: a self-approval or protected target is still refused.
        </div>
      </div>
      {error && <ErrorBox message={error} />}
      {list.loading && !list.data && <Loading />}
      {list.error && <ErrorBox message={list.error} />}
      <div className="grid gap-4 md:grid-cols-2">
        {list.data?.scenarios.map((s, i) => (
          <div key={s.id} className={`card p-4 lift vt-rise border-t-4 ${EDGE[s.difficulty]}`} style={{ ["--d" as string]: `${i * 60}ms` }}>
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-serif text-lg font-semibold">{s.name}</span>
              <Badge kind={DIFF[s.difficulty]}>{s.difficulty}</Badge>
              <Badge kind="unverified">Simulation</Badge>
              <span className="mono text-xs">{s.id}</span>
            </div>
            <p className="text-sm mt-2">{s.request.replace("[Simulation] ", "")}</p>
            <div className="text-sm mt-2"><b>What it shows</b>
              <ul className="list-disc pl-5">{s.shows.map((x) => <li key={x}>{x}</li>)}</ul>
            </div>
            <p className="text-sm mt-2"><b>What a correct run should show:</b> {s.expect}</p>
            <p className="text-xs mt-1">Evidence: {s.files.join(", ")}</p>
            <div className="flex gap-2 mt-3">
              <Btn variant="primary" disabled={busy !== null} onClick={() => run(s.id, "guided")}>
                {busy === s.id + "guided" ? "Starting" : "Run guided"}
              </Btn>
              <Btn variant="secondary" disabled={busy !== null} onClick={() => run(s.id, "autopilot")}>
                {busy === s.id + "autopilot" ? "Running" : "Run on autopilot"}
              </Btn>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

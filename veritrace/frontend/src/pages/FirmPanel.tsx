import { useState } from "react";
import { api } from "../api";
import { can, useAuth } from "../auth";
import { Badge, ErrorBox, Section, useLoad } from "../ui";

const pct = (v: number | null | undefined) => (v == null ? "–" : `${Math.round(v * 100)}%`);

export default function FirmPanel() {
  const { user, authEnabled } = useAuth();
  const m = useLoad(api.firmMetrics);
  const a = useLoad(api.autonomy);
  const [err, setErr] = useState<string | null>(null);
  const isAdmin = !authEnabled || can(user, "admin");

  async function toggle() {
    if (!a.data) return;
    setErr(null);
    try {
      await api.setAutonomy(a.data.mode === "tiered" ? "manual" : "tiered");
      a.reload();
      m.reload();
    } catch (e) {
      setErr((e as Error).message);
    }
  }

  return (
    <Section title="Firm performance">
      {(m.error || a.error) && <ErrorBox message={(m.error || a.error) as string} />}
      {err && <ErrorBox message={err} />}
      {m.data && a.data && (
        <div className="card p-4 mb-4">
          <div className="flex flex-wrap items-center gap-3">
            <b>Autonomy</b>
            <Badge kind={a.data.mode === "tiered" ? "verified" : "neutral"}>{a.data.mode === "tiered" ? "Tiered: policy may approve Tier 1" : "Manual: a person approves every action"}</Badge>
            {isAdmin
              ? <button className="btn btn-paper" onClick={toggle}>{a.data.mode === "tiered" ? "Switch to manual" : "Switch to tiered"}</button>
              : <span className="text-xs">Only an administrator can change this.</span>}
          </div>
          <p className="text-sm mt-2">
            Tier 1 (low risk) may be approved by <span className="mono">{a.data.policy_name}</span> when a high-severity finding names the target and the
            leading explanation is strongly supported (at most {a.data.max_auto_per_incident} per case). Tier 2 and Tier 3 always need a named person.
            Every policy approval is in the audit chain and can be rolled back.
          </p>
          <div className="grid grid-cols-2 lg:grid-cols-5 gap-4 mt-3">
            <div><div className="text-2xl font-semibold">{m.data.human_touches_per_case ?? "–"}</div><div className="text-sm">human decisions per case</div></div>
            <div><div className="text-2xl font-semibold">{m.data.manual_touches_per_case ?? "–"}</div><div className="text-sm">per case with no autonomy</div></div>
            <div><div className="text-2xl font-semibold">{pct(m.data.automation_rate)}</div><div className="text-sm">of action decisions automatic</div></div>
            <div><div className="text-2xl font-semibold">{m.data.claims_verified}<span className="text-base"> / {m.data.claims_verified + m.data.claims_rejected}</span></div><div className="text-sm">agent claims verified</div></div>
            <div><div className="text-2xl font-semibold">{m.data.proposals_refused_by_verifier}</div><div className="text-sm">agent proposals refused</div></div>
          </div>
          <p className="text-xs mt-2">Across {m.data.cases} case(s), {m.data.agent_runs} agent run(s). A human decision is an approval, a rejection, or a customer waiver of missing evidence.</p>
        </div>
      )}
    </Section>
  );
}

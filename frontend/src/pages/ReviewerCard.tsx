import { useState } from "react";
import { Challenges, api } from "../api";
import { Btn } from "../motion";
import { Stamp } from "../viz";

/** Advisory challenges to the current reasoning. They never change a score, label or action. */
export default function ReviewerCard({ id, canRun }: { id: string; canRun: boolean }) {
  const [r, setR] = useState<Challenges | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const run = () => {
    setBusy(true);
    setErr("");
    api.challenges(id).then(setR).catch((e) => setErr(String(e.message ?? e))).finally(() => setBusy(false));
  };
  return (
    <div className="card p-4 border-l-4 border-l-clay">
      <div className="flex flex-wrap items-center gap-3">
        <h3 className="font-medium">Reviewer's challenges</h3>
        {r && <Stamp tone={r.source === "ai" ? "clay" : "blue"}>{r.source === "ai" ? "AI-drafted" : "Rule-based"}</Stamp>}
        <span className="flex-1" />
        <Btn variant="secondary" onClick={run} disabled={busy || !canRun}>{busy ? "Reviewing" : r ? "Review again" : "Challenge this"}</Btn>
      </div>
      <p className="text-xs mt-1">Advisory only. These questions never change the score, the labels or any action.</p>
      {err && <p className="text-sm mt-2 text-clay" role="alert">{err}</p>}
      {r && (
        <ul className="mt-3 space-y-2 text-sm">
          {r.challenges.length === 0 && <li>No challenges raised.</li>}
          {r.challenges.map((c, i) => (
            <li key={i}>{c.challenge}{c.cites.length > 0 && <span className="font-mono text-xs ml-2">{c.cites.join(", ")}</span>}</li>
          ))}
        </ul>
      )}
      {r?.note && <p className="text-xs mt-2">{r.note}</p>}
    </div>
  );
}

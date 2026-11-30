import { useEffect, useState } from "react";
import { api } from "../api";
import { Btn } from "../motion";
import { Stamp } from "../viz";

type Brief = { source: "ai" | "rule-based"; label: string; text: string; note: string };

/** Plain-language brief. Rule-based by default; AI-drafted only when the server has it switched on, and always labelled. */
export default function BriefCard({ id, canRun }: { id: string; canRun: boolean }) {
  const [on, setOn] = useState(false);
  const [brief, setBrief] = useState<Brief | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  useEffect(() => {
    api.aiBriefStatus(id).then((s) => setOn(s.available)).catch(() => setOn(false));
  }, [id]);
  const run = () => {
    setBusy(true);
    setErr("");
    api.aiBrief(id).then(setBrief).catch((e) => setErr(String(e.message ?? e))).finally(() => setBusy(false));
  };
  return (
    <div className="card p-4 border-l-4 border-l-sky">
      <div className="flex flex-wrap items-center gap-3">
        <h3 className="font-medium">Plain-language brief</h3>
        {brief && <Stamp tone={brief.source === "ai" ? "clay" : "blue"}>{brief.source === "ai" ? "AI-drafted" : "Rule-based"}</Stamp>}
        <span className="flex-1" />
        <Btn variant="secondary" onClick={run} disabled={busy || !canRun}>
          {busy ? "Writing" : brief ? "Write again" : on ? "Draft with AI" : "Write brief"}
        </Btn>
      </div>
      <p className="text-xs mt-1">
        {on
          ? "AI drafting is on. Only finding titles, hypothesis labels and gaps are sent to the model, never evidence files. A draft that cites unknown records is rejected."
          : "AI drafting is off, so this brief is built from fixed rules."}
      </p>
      {err && <p className="text-sm mt-2 text-clay" role="alert">{err}</p>}
      {brief && (
        <div className="mt-3">
          <p className="text-sm">{brief.text}</p>
          <p className="text-xs mt-2">{brief.label} {brief.note}</p>
        </div>
      )}
    </div>
  );
}

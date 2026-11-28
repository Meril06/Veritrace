import { FormEvent, useState } from "react";
import { useNavigate } from "react-router-dom";
import { api } from "../api";
import { ErrorBox, PageHead } from "../ui";

const CATEGORIES = [
  ["phishing", "Phishing"],
  ["malware", "Malware"],
  ["network", "Network activity"],
  ["account", "Account compromise"],
  ["data", "Data exposure"],
  ["other", "Other"],
];
const SEVERITIES = [
  ["low", "Low"],
  ["medium", "Medium"],
  ["high", "High"],
  ["critical", "Critical"],
];

export default function IncidentIntake() {
  const nav = useNavigate();
  const [files, setFiles] = useState<File[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    setBusy(true);
    setError(null);
    try {
      const incident = await api.createIncident({
        title: String(form.get("title") || ""),
        description: String(form.get("description") || ""),
        category: String(form.get("category")),
        severity: String(form.get("severity")),
        incident_date: String(form.get("incident_date") || "") || null,
        affected: String(form.get("affected") || ""),
      });
      const uploaded = files.length ? await api.upload(incident.id, files) : { results: [] };
      nav(`/incidents/${incident.id}`, { state: { intake: uploaded.results } });
    } catch (err) {
      setError((err as Error).message);
      setBusy(false);
    }
  }

  return (
    <div className="max-w-[1100px]">
      <PageHead kicker="Work" title="New incident" sub={<>Describe the incident and attach evidence. Files are hashed and stored read-only. They are never
        executed.</>} />
      {error && <ErrorBox message={error} />}
      <div className="grid gap-5 lg:grid-cols-[minmax(0,1fr)_300px] items-start">
      <form onSubmit={submit} className="card p-5 flex flex-col gap-4">
        <div>
          <label htmlFor="title">Title</label>
          <input id="title" name="title" required maxLength={200} placeholder="Fake invoice email reported" />
        </div>
        <div>
          <label htmlFor="description">Description</label>
          <textarea id="description" name="description" maxLength={5000} />
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <label htmlFor="category">Category</label>
            <select id="category" name="category" defaultValue="phishing">
              {CATEGORIES.map(([v, l]) => (
                <option key={v} value={v}>
                  {l}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label htmlFor="severity">Severity</label>
            <select id="severity" name="severity" defaultValue="medium">
              {SEVERITIES.map(([v, l]) => (
                <option key={v} value={v}>
                  {l}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label htmlFor="incident_date">Incident date</label>
            <input id="incident_date" name="incident_date" type="date" />
          </div>
          <div>
            <label htmlFor="affected">Affected user or system</label>
            <input id="affected" name="affected" maxLength={200} placeholder="user-001 / device-001" />
          </div>
        </div>
        <div>
          <label htmlFor="files">Evidence files</label>
          <input
            id="files"
            type="file"
            multiple
            accept=".eml,.txt,.csv,.json"
            onChange={(e) => setFiles(Array.from(e.target.files ?? []))}
          />
          <p className="text-xs mt-1">
            .eml, .txt, .csv or .json, up to 5 MB each. Anything else is quarantined, not analysed.
          </p>
        </div>
        <div>
          <button className="btn btn-primary" disabled={busy} type="submit">
            {busy ? "Creating..." : "Create incident"}
          </button>
        </div>
      </form>
      <aside className="grid gap-3 content-start">
          {[["01", "Hashed on arrival", "Each file gets a SHA-256 fingerprint and is stored read-only.", "tile-blue"],
            ["02", "Never executed", "Files are read as text. Anything unexpected is quarantined, not opened.", "tile-sky"],
            ["03", "Analysed next", "Analyst modules record observations, then reasoning builds findings from them.", "tile-mist"],
            ["04", "Nothing assumed", "Whatever evidence is missing is listed as a gap, not guessed.", "tile-clay"]].map(([n, h, d, c], i) => (
            <div key={n} className={`tile ${c} vt-rise`} style={{ ["--d" as string]: `${i * 70}ms` }}>
              <div className="font-mono text-xs">{n}</div>
              <div className="font-serif text-lg font-semibold">{h}</div>
              <p className="text-xs mt-1">{d}</p>
            </div>
          ))}
        </aside>
      </div>
    </div>
  );
}

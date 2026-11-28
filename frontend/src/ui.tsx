import { motion } from "framer-motion";
import { ReactNode, useCallback, useEffect, useState } from "react";
import { CountUp } from "./motion";
import { HeroArt, Icon } from "./brand";

/** Load async data once and on demand. */
export function useLoad<T>(fn: () => Promise<T>, deps: unknown[] = []) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  // eslint-disable-next-line react-hooks/exhaustive-deps
  const run = useCallback(fn, deps);

  const reload = useCallback(() => {
    setLoading(true);
    run()
      .then((d) => {
        setData(d);
        setError(null);
      })
      .catch((e: Error) => setError(e.message))
      .finally(() => setLoading(false));
  }, [run]);

  useEffect(reload, [reload]);
  return { data, error, loading, reload };
}

export function fmtTime(iso: string): string {
  return iso.replace("T", " ").replace("Z", " UTC");
}

export function fmtSize(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

export const short = (hash: string, n = 12) => `${hash.slice(0, n)}…`;

export type BadgeKind =
  | "observed"
  | "inferred"
  | "unverified"
  | "contradicted"
  | "verified"
  | "failed"
  | "attention"
  | "severe"
  | "neutral";

const BADGE_STYLE: Record<BadgeKind, string> = {
  observed: "border-l-4 border-l-blue border border-line bg-paper text-ink",
  inferred: "border border-dashed border-blue bg-paper text-ink",
  unverified: "border border-dashed border-ink bg-mist text-ink",
  contradicted: "border-l-4 border-l-clay border border-line bg-clay-tint text-ink",
  verified: "border border-blue bg-blue text-paper",
  failed: "border border-clay bg-clay text-ink",
  attention: "border-l-4 border-l-clay border border-line bg-clay-tint text-ink",
  severe: "border border-clay bg-clay text-ink",
  neutral: "border border-line bg-mist text-ink",
};

/** Status is always a text label plus a shape, never colour alone. */
export function Badge({
  kind,
  children,
  pop = false,
}: {
  kind: BadgeKind;
  children: ReactNode;
  /** Result badges (verification outcomes) settle in with a short fade and 6% scale. */
  pop?: boolean;
}) {
  const cls = `inline-block whitespace-nowrap rounded px-2 py-0.5 text-xs font-medium ${BADGE_STYLE[kind]}`;
  if (!pop) return <span className={cls}>{children}</span>;
  return (
    <motion.span
      className={cls}
      initial={{ opacity: 0, scale: 0.94 }}
      animate={{ opacity: 1, scale: 1 }}
      transition={{ duration: 0.16, ease: [0.2, 0, 0, 1] }}
    >
      {children}
    </motion.span>
  );
}

const SEV_LABEL = { info: "Info", low: "Low", medium: "Medium", high: "High" } as const;

export function findingSeverity(sev: "info" | "low" | "medium" | "high") {
  const kind: BadgeKind = sev === "high" ? "severe" : sev === "medium" ? "attention" : "neutral";
  return <Badge kind={kind}>{SEV_LABEL[sev]}</Badge>;
}

export function basisBadge(c: "observed" | "inferred") {
  return <Badge kind={c}>{c === "observed" ? "Observed" : "Inferred"}</Badge>;
}

export type Tone = "paper" | "blue" | "sky" | "mist" | "clay";

export function Stat({ value, label, note, tone = "paper", icon, delay = 0, wide = false }:
  { value: number | string; label: string; note?: string; tone?: Tone; icon?: string; delay?: number; wide?: boolean }) {
  return (
    <div className={`tile tile-${tone} lift vt-rise ${wide ? "lg:col-span-2 tile-wide" : ""}`} style={{ ["--d" as string]: `${delay}ms` }}>
      <div className="flex items-start justify-between gap-2">
        <div className={`font-serif leading-none ${wide ? "text-[40px] lg:text-[64px]" : "text-[40px]"}`}><CountUp value={value} /></div>
        {icon && <span className="tile-icon"><Icon name={icon} size={20} /></span>}
      </div>
      <div className="font-medium mt-3">{label}</div>
      {note && <div className="text-xs mt-1 tile-note">{note}</div>}
    </div>
  );
}

export function Loading() {
  return <p className="py-4">Loading...</p>;
}

export function ErrorBox({ message }: { message: string }) {
  return (
    <div className="border-l-4 border-l-clay border border-line bg-clay-tint rounded p-3 my-3" role="alert">
      <strong>Something went wrong.</strong> {message}
    </div>
  );
}

export function Section({
  title,
  action,
  children,
}: {
  title: string;
  action?: ReactNode;
  children: ReactNode;
}) {
  const [open, setOpen] = useState(true);
  return (
    <section className={`mb-8 folder ${open ? "" : "folder-shut"}`}>
      <div className="flex items-center gap-3 mb-3">
        <span aria-hidden="true" className="sec-mark shrink-0" />
        <h2 className="shrink-0">
          <button type="button" className="folder-btn" aria-expanded={open} onClick={() => setOpen((o) => !o)} title={open ? "File this section away" : "Open this section"}>
            {title}<span aria-hidden="true" className="folder-caret" />
          </button>
        </h2>
        <span aria-hidden="true" className="flex-1 border-t border-line" />
        {action}
      </div>
      <div className="folder-body"><div className="folder-inner">{children}</div></div>
    </section>
  );
}

/** A hash or other long identifier shown as a redaction bar until hovered or focused. */
export function Redact({ children, title }: { children: ReactNode; title?: string }) {
  return <span className="redact" tabIndex={0} title={title ?? "Hover or focus to reveal"}>{children}</span>;
}

export function TableWrap({ children }: { children: ReactNode }) {
  return <div className="card overflow-x-auto">{children}</div>;
}

export function Empty({ children }: { children: ReactNode }) {
  return (
    <div className="card p-4 flex items-center gap-4">
      <svg width="44" height="44" viewBox="0 0 44 44" aria-hidden="true" className="shrink-0">
        <rect x="3" y="9" width="38" height="28" rx="3" fill="#D0E2E8" stroke="#2A6F97" strokeWidth="1.6" />
        <path d="M3 9l5-5h12l4 5" fill="#89C2D9" stroke="#2A6F97" strokeWidth="1.6" strokeLinejoin="round" />
        <path d="M11 28l6-8 5 5 4-6 6 9" fill="none" stroke="#2A6F97" strokeWidth="1.6" strokeLinejoin="round" />
        <rect x="30" y="24" width="5" height="5" fill="#C17C5A" />
      </svg>
      <div>{children}</div>
    </div>
  );
}

export function severityBadge(severity: string) {
  const kind: BadgeKind = severity === "critical" || severity === "high" ? "attention" : "neutral";
  return <Badge kind={kind}>{severity[0].toUpperCase() + severity.slice(1)}</Badge>;
}

export function statusLabel(status: string) {
  const m: Record<string, string> = { new: "New", open: "New", investigating: "Investigating", awaiting_approval: "Awaiting approval",
    contained: "Contained", resolved: "Resolved", closed: "Closed" };
  return m[status] ?? status;
}

/** Page title block: small label above, title, one line of context, and the main action at the right. */
export function PageHead({ kicker, title, sub, action }: { kicker?: ReactNode; title: string; sub?: ReactNode; action?: ReactNode }) {
  return (
    <div className="relative flex flex-wrap items-end justify-between gap-3 mb-6 pb-4 border-b border-line">
      <span aria-hidden="true" className="vt-grow absolute left-0 -bottom-px h-[3px] w-14 bg-clay" />
      <div className="min-w-0">
        {kicker && <div><span className="tab-chip">{kicker}</span></div>}
        <h1>{title}</h1>
        {sub && <p className="mt-1">{sub}</p>}
      </div>
      {action}
    </div>
  );
}

/** Header of a single case (incident or service): ID tag, title, badges and a row of facts, on a mist band with a blue top edge. */
export function CaseBand({ crumbs, tag, title, badges, facts, actions, extra }: {
  crumbs?: ReactNode; tag?: string; title: string; badges?: ReactNode;
  facts?: { label: string; value: ReactNode }[]; actions?: ReactNode; extra?: ReactNode;
}) {
  return (
    <header className="band vt-rise mb-6">
      {crumbs && <div className="text-xs mb-2">{crumbs}</div>}
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2 mb-1.5">
            {tag && <span className="mono idtag">{tag}</span>}
            {badges}
          </div>
          <h1>{title}</h1>
        </div>
        {actions && <div className="flex flex-wrap gap-2">{actions}</div>}
      </div>
      {facts && facts.length > 0 && (
        <dl className="facts">
          {facts.map((f) => (
            <div key={f.label}><dt>{f.label}</dt><dd>{f.value}</dd></div>
          ))}
        </dl>
      )}
      {extra}
    </header>
  );
}

/** Page opener for the main screens: a solid blue band with the title, one line that says what needs doing, and actions. */
export function Hero({ kicker, title, line, actions }: { kicker: string; title: string; line: ReactNode; actions?: ReactNode }) {
  const [lead, ...rest] = title.split(":");
  return (
    <section className="hero vt-rise mb-5">
      <HeroArt />
      <div className="relative">
        <span className="tab-chip tab-chip-paper">{kicker}</span>
        <h1 className="text-paper">
          {rest.length ? (<>{lead}:<br /><em className="hero-em">{rest.join(":").trim()}</em></>) : title}
        </h1>
        <p className="mt-2 text-paper max-w-[600px]">{line}</p>
      </div>
      {actions && <div className="relative flex flex-wrap gap-2">{actions}</div>}
    </section>
  );
}

/** A row of small counts on a mist panel. Counts that need attention turn clay. */
export function HealthStrip({ items }: { items: { label: string; value: number | string; warn?: boolean }[] }) {
  return (
    <div className="strip vt-rise" style={{ ["--d" as string]: "200ms" }}>
      {items.map((i) => (
        <div key={i.label} className={i.warn && Number(i.value) > 0 ? "warn" : ""}>
          <div className="strip-v"><CountUp value={typeof i.value === "string" && /^\d+$/.test(i.value) ? Number(i.value) : i.value} /></div>
          <div className="strip-l">{i.label}</div>
        </div>
      ))}
    </div>
  );
}

import { motion } from "framer-motion";
import { ReactNode, useCallback, useEffect, useState } from "react";
import { CountUp } from "./motion";
import { HeroArt, Icon } from "./brand";
import DotGrid from "./ui-kit/reactbits/DotGrid";
import BlurText from "./ui-kit/reactbits/BlurText";
import DecryptedText from "./ui-kit/reactbits/DecryptedText";
import Magnet from "./ui-kit/reactbits/Magnet";
import { TiltCard } from "./ui-kit/motion/TiltCard";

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

// Untitled UI badge anatomy: pill, 1px inset ring, optional dot. Status is a text label plus a shape, never colour alone.
const BADGE_STYLE: Record<BadgeKind, { root: string; dot: string }> = {
  observed: { root: "ring-1 ring-inset bg-pri/10 text-pri ring-pri/30", dot: "bg-pri" },
  inferred: { root: "bg-transparent text-on border border-dashed border-pri/60", dot: "bg-transparent ring-1 ring-pri" },
  unverified: { root: "bg-s4 text-on-var border border-dashed border-outline", dot: "bg-outline" },
  contradicted: { root: "ring-1 ring-inset bg-clay-tint text-acc-soft ring-acc/50", dot: "bg-acc" },
  verified: { root: "bg-pri text-on-pri ring-pri", dot: "bg-on-pri" },
  failed: { root: "ring-1 ring-inset bg-acc text-on-acc ring-acc", dot: "bg-on-acc" },
  attention: { root: "ring-1 ring-inset bg-clay-tint text-acc-soft ring-acc/50", dot: "bg-acc" },
  severe: { root: "ring-1 ring-inset bg-err-c text-on-err-c ring-err/40", dot: "bg-err" },
  neutral: { root: "ring-1 ring-inset bg-s4 text-on-var ring-line", dot: "bg-outline" },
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
  const st = BADGE_STYLE[kind];
  const cls = `inline-flex items-center gap-1.5 whitespace-nowrap rounded-full px-2.5 py-0.5 text-xs font-semibold ${st.root}`;
  const dot = <i aria-hidden="true" className={`inline-block h-1.5 w-1.5 rounded-full ${st.dot}`} />;
  if (!pop) return <span className={cls}>{dot}{children}</span>;
  return (
    <motion.span
      className={cls}
      initial={{ opacity: 0, scale: 0.94 }}
      animate={{ opacity: 1, scale: 1 }}
      transition={{ duration: 0.2, ease: [0.2, 0, 0, 1] }}
    >
      {dot}{children}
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
    <TiltCard className={`tile tile-${tone} vt-rise ${wide ? "lg:col-span-2 tile-wide" : ""}`} max={4} lift={3} style={{ ["--d" as string]: `${delay}ms` }}>
      <div className="flex items-start justify-between gap-2">
        <div className={`font-serif leading-none ${wide ? "text-[40px] lg:text-[64px]" : "text-[40px]"}`}><CountUp value={value} /></div>
        {icon && <span className="tile-icon"><Icon name={icon} size={20} /></span>}
      </div>
      <div className="font-medium mt-3">{label}</div>
      {note && <div className="text-xs mt-1 tile-note">{note}</div>}
    </TiltCard>
  );
}

export function Loading() {
  return <p className="py-4 flex items-center gap-3" role="status"><span className="uv-dots" aria-hidden="true"><i /><i /><i /></span>Loading</p>;
}

export function ErrorBox({ message }: { message: string }) {
  return (
    <div className="vt-shake border-l-4 border-l-clay border border-line bg-clay-tint rounded-xl p-3 my-3" role="alert">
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
        <h2 className="min-w-0">
          <button type="button" className="folder-btn" aria-expanded={open} onClick={() => setOpen((o) => !o)} title={open ? "File this section away" : "Open this section"}>
            {title}<span aria-hidden="true" className="folder-caret" />
          </button>
        </h2>
        <span aria-hidden="true" className="sec-line flex-1 border-t border-line" />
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
        <rect x="3" y="9" width="38" height="28" rx="3" fill="#2A2A28" stroke="#8BD6B6" strokeWidth="1.6" />
        <path d="M3 9l5-5h12l4 5" fill="#5E9482" stroke="#8BD6B6" strokeWidth="1.6" strokeLinejoin="round" />
        <path d="M11 28l6-8 5 5 4-6 6 9" fill="none" stroke="#8BD6B6" strokeWidth="1.6" strokeLinejoin="round" />
        <rect x="30" y="24" width="5" height="5" fill="#D97706" />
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
        <h1><BlurText text={title} delay={55} stepDuration={0.3} blur={8} distance={18} /></h1>
        {sub && <p className="mt-1">{sub}</p>}
      </div>
      {action && <Magnet padding={50} magnetStrength={8} wrapperClassName="inline-block" innerClassName="inline-block">{action}</Magnet>}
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
            {tag && <span className="mono idtag"><DecryptedText text={tag} speed={45} maxIterations={10} sequential animateOn="view" /></span>}
            {badges}
          </div>
          <h1><BlurText text={title} delay={55} stepDuration={0.3} blur={8} distance={18} /></h1>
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
    <section className="hero vt-rise mb-5 no-reveal">
      <div className="hero-bg" aria-hidden="true">
        <DotGrid dotSize={3.5} gap={22} baseColor="#2A2A28" activeColor="#8BD6B6" glow={0} proximity={130} swell={1} />
      </div>
      <HeroArt />
      <div className="relative">
        <span className="tab-chip tab-chip-paper">{kicker}</span>
        <h1>
          {rest.length ? (<>{lead}:<br /><em className="hero-em">{rest.join(":").trim()}</em></>) : <BlurText text={title} delay={60} stepDuration={0.32} blur={10} distance={22} />}
        </h1>
        <p className="mt-2 max-w-[600px]">{line}</p>
      </div>
      {actions && <Magnet padding={60} magnetStrength={9} wrapperClassName="inline-block" innerClassName="flex flex-wrap gap-2">{actions}</Magnet>}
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

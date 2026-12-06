import { AnimatePresence, MotionConfig, MotionGlobalConfig, motion, useInView, useReducedMotion } from "framer-motion";
import { ButtonHTMLAttributes, ReactNode, useEffect, useRef, useState } from "react";

/**
 * Motion kit. Rules (docs/ui-system.md, section 3):
 *  - ease-out tweens, 100 to 700 ms; no springs on content
 *  - blocks reveal as they scroll into view (flow.tsx), bars grow and lines draw once
 *  - only the loaders (uv-dots, uv-spin) and the sign-in aurora loop
 *  - everything is off when the user prefers reduced motion
 */
export const EASE = [0.2, 0, 0, 1] as const;

export function MotionRoot({ children }: { children: ReactNode }) {
  // Framer's own reducedMotion setting keeps fades running. When the user asks for less motion
  // we go further and make every animation finish instantly.
  const reduce = useReducedMotion();
  MotionGlobalConfig.skipAnimations = Boolean(reduce);
  return (
    <MotionConfig reducedMotion="user" transition={{ duration: 0.18, ease: EASE }}>
      {children}
    </MotionConfig>
  );
}

/** Content fades in and rises 6px on route change. */
export function PageTransition({ children, id }: { children: ReactNode; id: string }) {
  return (
    <motion.div
      key={id}
      data-page
      initial={{ opacity: 0, y: 10 }}
      animate={{ opacity: 1, y: 0 }}
      exit={{ opacity: 0, y: -4 }}
      transition={{ duration: 0.22, ease: EASE }}
    >
      {children}
    </motion.div>
  );
}

/** Button with a small press-down. */
export function Btn(props: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: "primary" | "secondary" | "paper" | "sky" | "clay" }) {
  const { variant = "secondary", className = "", children, disabled, type = "button", onClick, id, title } = props;
  const expanded = props["aria-expanded"];
  return (
    <motion.button
      id={id}
      title={title}
      aria-expanded={expanded}
      type={type}
      disabled={disabled}
      onClick={onClick}
      whileTap={disabled ? undefined : { scale: 0.96 }}
      transition={{ duration: 0.08, ease: EASE }}
      className={`btn btn-${variant} ${className}`}
    >
      {children}
    </motion.button>
  );
}

/** Swap tab content with a quick fade. */
export function TabPanel({ id, children }: { id: string; children: ReactNode }) {
  return (
    <AnimatePresence mode="wait" initial={false}>
      <motion.div
        key={id}
        initial={{ opacity: 0, y: 4 }}
        animate={{ opacity: 1, y: 0 }}
        exit={{ opacity: 0 }}
        transition={{ duration: 0.12, ease: EASE }}
      >
        {children}
      </motion.div>
    </AnimatePresence>
  );
}

/** Tab strip (Untitled UI "button brand" style): a mint pill slides behind the active tab. */
export function Tabs<T extends string>({
  tabs,
  active,
  onChange,
  group,
}: {
  tabs: { id: T; label: string }[];
  active: T;
  onChange: (id: T) => void;
  group: string;
}) {
  return (
    <div role="tablist" className="flex gap-1 mb-5 overflow-x-auto p-1 rounded-xl bg-s2 border border-line w-full md:w-fit max-w-full">
      {tabs.map((t) => (
        <button
          key={t.id}
          role="tab"
          aria-selected={active === t.id}
          onClick={() => onChange(t.id)}
          className={`relative px-4 py-1.5 whitespace-nowrap shrink-0 rounded-lg text-[13.5px] font-semibold transition-colors duration-150 ${active === t.id ? "text-on-pri hover:bg-transparent" : "text-on-var hover:text-on"}`}
        >
          {active === t.id && (
            <motion.span
              layoutId={`tab-pill-${group}`}
              className="absolute inset-0 rounded-lg bg-pri"
              transition={{ type: "spring", stiffness: 500, damping: 38 }}
            />
          )}
          <span className="relative">{t.label}</span>
        </button>
      ))}
    </div>
  );
}

/** IDs that appear after the first load, so they can be highlighted once. */
export function useNewIds(ids: string[], ready: boolean): Set<string> {
  const known = useRef<Set<string> | null>(null);
  const [fresh, setFresh] = useState<Set<string>>(new Set());
  const key = ids.join("|");
  useEffect(() => {
    if (!ready) return;
    if (known.current === null) {
      known.current = new Set(ids);
      return;
    }
    const added = ids.filter((i) => !known.current!.has(i));
    if (added.length) {
      added.forEach((i) => known.current!.add(i));
      setFresh(new Set(added));
      // The highlight plays once. Clearing it stops it replaying when a tab or row remounts.
      const t = window.setTimeout(() => setFresh(new Set()), 1400);
      return () => window.clearTimeout(t);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, ready]);
  return fresh;
}

/** Table row. A newly added row briefly shows a mint background that fades away. */
export function Row({ fresh, children, className }: { fresh?: boolean; children: ReactNode; className?: string }) {
  if (!fresh) return <tr className={className}>{children}</tr>;
  return (
    <motion.tr
      className={className}
      initial={{ backgroundColor: "rgba(139,214,182,.35)" }}
      animate={{ backgroundColor: "rgba(139,214,182,0)" }}
      transition={{ duration: 1.1, ease: "easeOut" }}
    >
      {children}
    </motion.tr>
  );
}

/** Row that fades in and out as it is shown or hidden (use inside AnimatePresence). */
export function FadeRow({ children }: { children: ReactNode }) {
  return (
    <motion.tr
      initial={{ opacity: 0 }}
      animate={{ opacity: 1 }}
      exit={{ opacity: 0 }}
      transition={{ duration: 0.14, ease: EASE }}
    >
      {children}
    </motion.tr>
  );
}

/** Number that counts up once, when it scrolls into view (900 ms, ease-out). Plain text for non-numbers and for reduced motion. */
export function CountUp({ value, duration = 900 }: { value: number | string; duration?: number }) {
  const reduce = useReducedMotion();
  const target = typeof value === "number" ? value : NaN;
  const ref = useRef<HTMLSpanElement>(null);
  const inView = useInView(ref, { once: true, margin: "0px 0px -5% 0px" });
  const [shown, setShown] = useState<number>(reduce || Number.isNaN(target) ? target : 0);
  useEffect(() => {
    if (reduce || Number.isNaN(target)) { setShown(target); return; }
    if (!inView) return;
    let raf = 0;
    const start = performance.now();
    const tick = (now: number) => {
      const k = Math.max(0, Math.min(1, (now - start) / duration));
      setShown(Math.round(target * (1 - Math.pow(1 - k, 3))));
      if (k < 1) raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [target, duration, reduce, inView]);
  // the value can arrive late (a dash while loading, then a number), so never show a stale or NaN state
  const display = Number.isNaN(target) ? value : reduce ? target : Number.isFinite(shown) ? shown : 0;
  return <span ref={ref} className="tabular-nums">{display}</span>;
}

export { AnimatePresence, motion };

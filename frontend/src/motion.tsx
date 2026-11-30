import { AnimatePresence, MotionConfig, MotionGlobalConfig, motion, useReducedMotion } from "framer-motion";
import { ButtonHTMLAttributes, ReactNode, useEffect, useRef, useState } from "react";

/**
 * Motion kit. Rules (docs/ui-system.md, section 3):
 *  - plain tweens only: ease-out, 100 to 520 ms, no springs, no bounce
 *  - sections of a page rise in one after another once (CSS .stagger), bars grow and lines draw once
 *  - animate opacity, small translate, background colour only
 *  - nothing loops, pulses, glows, shimmers or types itself out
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
      className="stagger"
      initial={{ opacity: 0, y: 6 }}
      animate={{ opacity: 1, y: 0 }}
      exit={{ opacity: 0 }}
      transition={{ duration: 0.18, ease: EASE }}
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
      whileTap={disabled ? undefined : { scale: 0.97 }}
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

/** Tab strip whose underline slides between tabs. */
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
    <div role="tablist" className="flex gap-1 border-b border-line mb-4 overflow-x-auto pt-1">
      {tabs.map((t) => (
        <button
          key={t.id}
          role="tab"
          aria-selected={active === t.id}
          onClick={() => onChange(t.id)}
          className={`relative px-4 py-2 whitespace-nowrap shrink-0 rounded-t border border-b-0 ${active === t.id ? "bg-paper font-semibold hover:bg-paper" : "bg-mist hover:bg-sky"}`}
        >
          {t.label}
          {active === t.id && (
            <motion.span
              layoutId={`tab-underline-${group}`}
              className="absolute left-0 right-0 -top-px h-[4px] bg-blue"
              transition={{ duration: 0.18, ease: EASE }}
            />
          )}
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

/** Table row. A newly added row briefly shows a sky background that fades away. */
export function Row({ fresh, children, className }: { fresh?: boolean; children: ReactNode; className?: string }) {
  if (!fresh) return <tr className={className}>{children}</tr>;
  return (
    <motion.tr
      className={className}
      initial={{ backgroundColor: "rgba(137,194,217,1)" }}
      animate={{ backgroundColor: "rgba(137,194,217,0)" }}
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

/** Number that counts up once when it appears (700 ms, ease-out). Plain text for non-numbers and for reduced motion. */
export function CountUp({ value, duration = 700 }: { value: number | string; duration?: number }) {
  const reduce = useReducedMotion();
  const target = typeof value === "number" ? value : NaN;
  const [shown, setShown] = useState<number>(reduce || Number.isNaN(target) ? target : 0);
  useEffect(() => {
    if (reduce || Number.isNaN(target)) { setShown(target); return; }
    let raf = 0;
    const start = performance.now();
    const tick = (now: number) => {
      const k = Math.min(1, (now - start) / duration);
      setShown(Math.round(target * (1 - Math.pow(1 - k, 3))));
      if (k < 1) raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [target, duration, reduce]);
  return <>{Number.isNaN(target) ? value : shown}</>;
}

export { AnimatePresence, motion };

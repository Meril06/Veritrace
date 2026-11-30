import { useEffect, useMemo, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Icon } from "./brand";

export type PaletteItem = { label: string; group: string; icon: string; to?: string; run?: () => void };

/** Jump-to palette. Ctrl/Cmd+K, or "/" when no field has focus. Arrow keys move, Enter opens, Esc closes. */
export function Palette({ items, open, setOpen }: { items: PaletteItem[]; open: boolean; setOpen: (o: boolean) => void }) {
  const nav = useNavigate();
  const [q, setQ] = useState("");
  const [i, setI] = useState(0);
  const input = useRef<HTMLInputElement>(null);

  const shown = useMemo(() => {
    const t = q.trim().toLowerCase();
    return t ? items.filter((x) => `${x.label} ${x.group}`.toLowerCase().includes(t)) : items;
  }, [q, items]);

  useEffect(() => {
    const h = (e: KeyboardEvent) => {
      const el = e.target as HTMLElement | null;
      const typing = !!el && (/^(INPUT|TEXTAREA|SELECT)$/.test(el.tagName) || el.isContentEditable);
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); setOpen(!open); }
      else if (e.key === "/" && !typing && !open) { e.preventDefault(); setOpen(true); }
    };
    window.addEventListener("keydown", h);
    return () => window.removeEventListener("keydown", h);
  }, [open, setOpen]);

  useEffect(() => { if (open) { setQ(""); setI(0); window.setTimeout(() => input.current?.focus(), 0); } }, [open]);
  useEffect(() => setI(0), [q]);
  if (!open) return null;

  const go = (x: PaletteItem) => { setOpen(false); if (x.run) x.run(); else if (x.to) nav(x.to); };
  const onKey = (e: React.KeyboardEvent) => {
    if (e.key === "Escape") { e.preventDefault(); setOpen(false); }
    else if (e.key === "ArrowDown") { e.preventDefault(); setI((n) => Math.min(shown.length - 1, n + 1)); }
    else if (e.key === "ArrowUp") { e.preventDefault(); setI((n) => Math.max(0, n - 1)); }
    else if (e.key === "Enter" && shown[i]) { e.preventDefault(); go(shown[i]); }
  };

  return (
    <div className="pal-scrim" onMouseDown={(e) => { if (e.target === e.currentTarget) setOpen(false); }}>
      <div className="pal vt-rise" role="dialog" aria-modal="true" aria-label="Jump to" onKeyDown={onKey}>
        <div className="pal-head">
          <span className="tab-chip tab-chip-clay">Jump to</span>
          <input ref={input} value={q} onChange={(e) => setQ(e.target.value)} placeholder="Type a page or action" aria-label="Search pages and actions"
            role="combobox" aria-expanded="true" aria-controls="pal-list" autoComplete="off" />
        </div>
        <ul id="pal-list" role="listbox" className="pal-list">
          {shown.length === 0 && <li className="pal-none">Nothing matches that.</li>}
          {shown.map((x, n) => (
            <li key={x.label} role="option" aria-selected={n === i} className={n === i ? "on" : ""} onMouseEnter={() => setI(n)} onClick={() => go(x)}>
              <span className="pal-n">{String(n + 1).padStart(2, "0")}</span>
              <Icon name={x.icon} />
              <span className="pal-l">{x.label}</span>
              <span className="pal-g">{x.group}</span>
            </li>
          ))}
        </ul>
        <div className="pal-foot"><span><kbd>↑</kbd><kbd>↓</kbd> move</span><span><kbd>Enter</kbd> open</span><span><kbd>Esc</kbd> close</span></div>
      </div>
    </div>
  );
}

/** A tape down the right edge: ticks, and a clay marker showing how far down the page you are. Click the tape to jump. */
export function ScrollTape({ watch }: { watch: string }) {
  const [p, setP] = useState(0);
  const [show, setShow] = useState(false);
  useEffect(() => {
    const f = () => {
      const d = document.documentElement;
      const max = d.scrollHeight - d.clientHeight;
      setShow(max > 240);
      setP(max > 0 ? Math.min(1, Math.max(0, d.scrollTop / max)) : 0);
    };
    f();
    const t = window.setTimeout(f, 500);
    window.addEventListener("scroll", f, { passive: true });
    window.addEventListener("resize", f);
    return () => { window.clearTimeout(t); window.removeEventListener("scroll", f); window.removeEventListener("resize", f); };
  }, [watch]);
  if (!show) return null;
  const jump = (e: React.MouseEvent<HTMLDivElement>) => {
    const r = e.currentTarget.getBoundingClientRect();
    const d = document.documentElement;
    window.scrollTo({ top: ((e.clientY - r.top) / r.height) * (d.scrollHeight - d.clientHeight) });
  };
  return (
    <div className="tape" onClick={jump} role="presentation" title="Click to jump" style={{ ["--p" as string]: String(p) }}>
      <span className="tape-mark" aria-hidden="true">{Math.round(p * 100)}</span>
    </div>
  );
}

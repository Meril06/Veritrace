import { useEffect, useRef, useState } from "react";
import { Icon } from "./brand";

/**
 * Scroll flow, applied to every page without each page opting in.
 *  1. Reveal: page blocks (cards, tiles, bands, lanes, section headings...) wait, then rise in as they enter the viewport.
 *     Siblings arrive one after another. A MutationObserver picks up blocks that render after data loads.
 *  2. Progress: a thin bar at the top shows how far down the page you are; a round button jumps back up.
 *  3. Parallax: anything with .parallax drifts against the scroll (--sy is the scroll distance in px).
 *  4. Direction: cards that sit side by side slide in from alternating sides.
 * Everything is skipped when the user prefers reduced motion.
 */
const BLOCK =
  ".card, .tile, .band, .hero, .strip, .lane, .verdict, .clock, .ask, .floor-head, .rail, .chevs, .echain, .meter, .marquee-strip, .draft-doc, section > div:first-child, .reveal";

function scan(root: HTMLElement, io: IntersectionObserver) {
  const seen = new Map<Element, number>();
  root.querySelectorAll<HTMLElement>(BLOCK).forEach((el) => {
    if (el.dataset.rv || el.closest(".no-reveal")) return;
    const parent = el.parentElement;
    // blocks nested inside another block arrive with it
    if (parent && parent.closest(BLOCK) && !parent.closest(".lanes, .grid, .reg-grid, .verdicts")) return;
    if (parent && parent.closest(BLOCK) && parent.closest(".card, .tile, .band, .hero, .lane")) return;
    const n = seen.get(parent as Element) ?? 0;
    seen.set(parent as Element, n + 1);
    el.dataset.rv = "1";
    el.classList.add("rv");
    el.style.setProperty("--rv-d", `${Math.min(n, 7) * 70}ms`);
    if (parent?.classList.contains("grid") && el.matches(".card, .tile, .lane")) el.classList.add(n % 2 === 0 ? "rv-left" : "rv-right");
    // content that renders after the reader has already scrolled past it needs no entrance
    if (el.getBoundingClientRect().bottom < 0) el.classList.add("in");
    else io.observe(el);
  });
}

export function ScrollFlow({ watch }: { watch: string }) {
  const [show, setShow] = useState(false);
  const bar = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const root = document.querySelector<HTMLElement>("main");
    if (!root || reduce) return;
    const io = new IntersectionObserver(
      (entries) => entries.forEach((e) => { if (e.isIntersecting) { e.target.classList.add("in"); io.unobserve(e.target); } }),
      { threshold: 0.06, rootMargin: "0px 0px -4% 0px" },
    );
    let queued = 0;
    const queue = () => { if (!queued) queued = window.setTimeout(() => { queued = 0; scan(root, io); }, 30); };
    scan(root, io);
    const mo = new MutationObserver(queue);
    mo.observe(root, { childList: true, subtree: true });
    // safety net: nothing may stay hidden if the observer never fires (print, hidden tabs, odd scroll parents)
    const safety = window.setInterval(() => {
      document.querySelectorAll<HTMLElement>(".rv:not(.in)").forEach((el) => {
        const r = el.getBoundingClientRect();
        if (r.top < window.innerHeight) el.classList.add("in");
      });
    }, 1200);
    const stop = window.setTimeout(() => window.clearInterval(safety), 20000);
    return () => { io.disconnect(); mo.disconnect(); window.clearInterval(safety); window.clearTimeout(stop); window.clearTimeout(queued); };
  }, [watch]);

  useEffect(() => {
    const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    let raf = 0;
    const tick = () => {
      raf = 0;
      const d = document.documentElement;
      const max = Math.max(1, d.scrollHeight - d.clientHeight);
      const y = window.scrollY;
      bar.current?.style.setProperty("--sp", String(Math.min(1, y / max)));
      if (!reduce) d.style.setProperty("--sy", String(Math.min(y, 600)));
      setShow(y > 520);
      document.querySelector(".topbar")?.classList.toggle("stuck", y > 6);
    };
    const on = () => { if (!raf) raf = requestAnimationFrame(tick); };
    tick();
    window.addEventListener("scroll", on, { passive: true });
    window.addEventListener("resize", on);
    return () => { window.removeEventListener("scroll", on); window.removeEventListener("resize", on); if (raf) cancelAnimationFrame(raf); };
  }, [watch]);

  return (
    <>
      <div ref={bar} className="scroll-progress" aria-hidden="true" />
      <button type="button" className={`to-top ${show ? "show" : ""}`} aria-label="Back to top" tabIndex={show ? 0 : -1}
        onClick={() => window.scrollTo({ top: 0, behavior: "smooth" })}>
        <Icon name="up" size={20} />
      </button>
    </>
  );
}

/** Brand mark and line icons. Flat, one stroke weight, palette colours only. */
import { ReactNode } from "react";

/** A case-file square with a trace running through it and one marked node. */
export function Mark({ size = 28, onDark = false }: { size?: number; onDark?: boolean }) {
  const edge = onDark ? "#FAF3E0" : "#2A6F97";
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" role="img" aria-label="VERITRACE">
      <rect x="2" y="2" width="28" height="28" rx="3" fill="none" stroke={edge} strokeWidth="2" />
      <path d="M7 9 L13 23 L19 12 L25 20" fill="none" stroke={edge} strokeWidth="2" strokeLinejoin="round" strokeLinecap="square" />
      <rect x="22" y="17" width="6" height="6" fill="#C17C5A" />
    </svg>
  );
}

const P: Record<string, ReactNode> = {
  dashboard: (<><rect x="3" y="3" width="7" height="8" /><rect x="14" y="3" width="7" height="5" /><rect x="14" y="12" width="7" height="9" /><rect x="3" y="15" width="7" height="6" /></>),
  services: (<><path d="M4 7h16v12H4z" /><path d="M4 7l3-3h5l2 3" /><path d="M8 13h8M8 16h5" /></>),
  lab: (<><path d="M9 3h6M10 3v6l-5 9a2 2 0 0 0 2 3h10a2 2 0 0 0 2-3l-5-9V3" /><path d="M8 15h8" /></>),
  evaluation: (<><path d="M4 20V4M4 20h16" /><path d="M8 16v-4M12 16V8M16 16v-6" /></>),
  plus: (<><rect x="3" y="3" width="18" height="18" /><path d="M12 8v8M8 12h8" /></>),
  admin: (<><path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z" /><path d="M9 12l2 2 4-4" /></>),
  out: (<><path d="M10 4H5v16h5" /><path d="M15 8l4 4-4 4M19 12H9" /></>),
  menu: (<><path d="M4 7h16M4 12h16M4 17h16" /></>),
  close: (<><path d="M6 6l12 12M18 6L6 18" /></>),
};

export function Icon({ name, size = 18 }: { name: keyof typeof P | string; size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7"
      strokeLinejoin="round" strokeLinecap="square" aria-hidden="true" className="shrink-0">
      {P[name]}
    </svg>
  );
}

/** Evidence-ledger picture for the sign-in side panel: linked records, one marked as disputed. Static. */
export function LedgerArt() {
  const rec = (x: number, y: number, id: string, hash: string, flag = false, d = 0) => (
    <g key={id} className="vt-rise" style={{ ["--d" as string]: `${d}ms` }}>
      <rect x={x} y={y} width="188" height="56" rx="3" fill="#FAF3E0" stroke={flag ? "#C17C5A" : "#14303F"} strokeWidth="1.5" strokeDasharray={flag ? "5 4" : undefined} />
      <rect x={x} y={y} width="5" height="56" fill={flag ? "#C17C5A" : "#2A6F97"} />
      <text x={x + 16} y={y + 22} fontFamily="IBM Plex Mono, monospace" fontSize="12" fontWeight="500" fill="#14303F">{id}</text>
      <text x={x + 16} y={y + 42} fontFamily="IBM Plex Mono, monospace" fontSize="11" fill="#14303F">sha256 {hash}</text>
      <text x={x + 172} y={y + 22} fontFamily="IBM Plex Sans, sans-serif" fontSize="10" fontWeight="600" textAnchor="end" fill="#14303F">{flag ? "DISPUTED" : "OBSERVED"}</text>
    </g>
  );
  return (
    <svg viewBox="0 0 260 330" className="w-full max-w-[300px]" role="img" aria-label="Three evidence records, each linked to the one before by its hash. One is marked disputed.">
      {rec(8, 8, "EV-001", "9f3a…c1", false, 150)}
      <g className="vt-fade" style={{ ["--d" as string]: "450ms" }}><path d="M102 64v26" stroke="#FAF3E0" strokeWidth="2" /><rect x="97" y="90" width="10" height="10" fill="#89C2D9" /></g>
      {rec(36, 104, "EV-002", "41be…07", false, 600)}
      <g className="vt-fade" style={{ ["--d" as string]: "900ms" }}><path d="M130 160v26" stroke="#FAF3E0" strokeWidth="2" /><rect x="125" y="186" width="10" height="10" fill="#89C2D9" /></g>
      {rec(64, 200, "EV-003", "e7d0…5a", true, 1050)}
      <path d="M158 256v22" stroke="#FAF3E0" strokeWidth="2" strokeDasharray="3 4" />
      <text x="158" y="304" fontFamily="IBM Plex Sans, sans-serif" fontSize="12" textAnchor="middle" fill="#FAF3E0">Each record carries the hash of the last.</text>
      <text x="158" y="322" fontFamily="IBM Plex Sans, sans-serif" fontSize="12" textAnchor="middle" fill="#FAF3E0">Change one and the chain shows it.</text>
    </svg>
  );
}

/** Case-board picture for the page heroes: three records staircase down, a trace runs to one marked node. Flat, draws once. */
export function HeroArt() {
  const card = (x: number, y: number, id: string, fill: string, d: number, flag = false) => (
    <g key={id} className="vt-rise" style={{ ["--d" as string]: `${d}ms` }}>
      <rect x={x} y={y} width="104" height="40" rx="3" fill={fill} stroke="#14303F" strokeWidth="1.5" strokeDasharray={flag ? "5 4" : undefined} />
      <rect x={x} y={y} width="6" height="40" fill={flag ? "#C17C5A" : "#2A6F97"} />
      <text x={x + 16} y={y + 17} fontFamily="IBM Plex Mono, monospace" fontSize="11" fontWeight="500" fill="#14303F">{id}</text>
      <rect x={x + 16} y={y + 25} width={flag ? 54 : 70} height="4" fill="#14303F" />
      <rect x={x + 16 + (flag ? 60 : 76)} y={y + 25} width="6" height="4" fill="#14303F" />
    </g>
  );
  const nodes: [number, number][] = [[196, 20], [232, 56], [262, 34], [296, 84]];
  return (
    <svg viewBox="0 0 320 166" className="hero-art" role="img" aria-label="Three evidence records linked to a trace that ends at one marked node.">
      {card(0, 6, "EV-001", "#FAF3E0", 150)}
      {card(52, 58, "EV-002", "#D0E2E8", 300)}
      {card(104, 110, "EV-003", "#FAF3E0", 450, true)}
      <path d="M104 26 H196" stroke="#FAF3E0" strokeWidth="2" strokeDasharray="3 4" fill="none" className="vt-fade" style={{ ["--d" as string]: "500ms" }} />
      <path d="M196 20 L232 56 L262 34 L296 84 L248 118" pathLength={1} className="vt-draw" style={{ ["--d" as string]: "600ms" }}
        fill="none" stroke="#FAF3E0" strokeWidth="2.5" strokeLinejoin="round" strokeLinecap="square" />
      {nodes.map(([x, y], i) => (
        <rect key={i} x={x - 5} y={y - 5} width="10" height="10" fill="#89C2D9" stroke="#14303F" strokeWidth="1.5" className="vt-fade" style={{ ["--d" as string]: `${700 + i * 120}ms` }} />
      ))}
      <rect x="243" y="113" width="10" height="10" fill="#C17C5A" stroke="#14303F" strokeWidth="1.5" className="vt-fade" style={{ ["--d" as string]: "1200ms" }} />
      <text x="316" y="150" fontFamily="IBM Plex Mono, monospace" fontSize="10" fill="#FAF3E0" textAnchor="end" className="vt-fade" style={{ ["--d" as string]: "1300ms" }}>3 records, 1 disputed</text>
    </svg>
  );
}

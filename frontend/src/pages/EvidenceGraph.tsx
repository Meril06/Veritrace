import "@xyflow/react/dist/style.css";
import { Background, Edge, Node, Position, ReactFlow, ReactFlowProvider } from "@xyflow/react";
import { useMemo, useState } from "react";
import { GraphEdge, GraphNode } from "../api";
import { Badge } from "../ui";

const COL: Record<GraphNode["type"], number> = {
  evidence: 0,
  indicator: 1,
  finding: 2,
  hypothesis: 3,
  contradiction: 4,
  gap: 4,
  action: 4,
  verification: 4,
};
const COL_TITLE = ["Evidence", "Indicators", "Findings", "Hypotheses", "Conflicts, gaps, actions"];
const W = 210;
const GX = 290;
const GY = 56;

const STATE_BORDER: Record<GraphNode["state"], string> = {
  observed: "#8BD6B6",
  inferred: "#8BD6B6",
  disputed: "#D97706",
  unverified: "#E4E2DF",
};

/** Every node upstream of `id` (what it was derived from, and what is missing or disputed). */
function upstream(id: string, edges: GraphEdge[]): Set<string> {
  const out = new Set<string>([id]);
  let frontier = [id];
  while (frontier.length) {
    const next: string[] = [];
    for (const e of edges) {
      if (e.type === "related_to") continue;
      if (frontier.includes(e.target) && !out.has(e.source)) {
        out.add(e.source);
        next.push(e.source);
      }
    }
    frontier = next;
  }
  return out;
}

function Legend() {
  return (
    <div className="flex flex-wrap gap-x-5 gap-y-1 text-xs mb-3">
      <span>
        <span className="inline-block w-6 border-t-2 border-blue align-middle mr-1" /> derived from, supports,
        addresses, verified by
      </span>
      <span>
        <span className="inline-block w-6 border-t-2 border-dashed border-blue align-middle mr-1" /> related to or inferred
      </span>
      <span>
        <span className="inline-block w-6 border-t-2 border-clay align-middle mr-1" /> contradicts
      </span>
      <span>
        <span className="inline-block w-6 border-t-2 border-dashed border-ink align-middle mr-1" /> weakens (missing evidence)
      </span>
      <span>Left bar: blue observed or inferred, clay disputed, dark unverified.</span>
    </div>
  );
}

function GraphInner({ nodes, edges }: { nodes: GraphNode[]; edges: GraphEdge[] }) {
  const [selected, setSelected] = useState<string | null>(null);
  const trace = useMemo(() => (selected ? upstream(selected, edges) : null), [selected, edges]);

  const flowNodes: Node[] = useMemo(() => {
    const counts: Record<number, number> = {};
    nodes.forEach((n) => (counts[COL[n.type]] = (counts[COL[n.type]] ?? 0) + 1));
    const tallest = Math.max(...Object.values(counts), 1);
    const row: Record<number, number> = {};
    const headers: Node[] = COL_TITLE.map((t, c) => ({
      id: `col-${c}`,
      position: { x: c * GX, y: 0 },
      data: { label: t },
      draggable: false,
      selectable: false,
      connectable: false,
      style: { width: W, border: "none", background: "transparent", fontSize: 12, fontWeight: 600, color: "#E4E2DF", textAlign: "left" as const, padding: 0 },
    }));
    const items: Node[] = nodes.map((n) => {
      const c = COL[n.type];
      const r = (row[c] = (row[c] ?? -1) + 1);
      const offset = ((tallest - counts[c]) * GY) / 2; // centre each column against the tallest
      const dim = trace && !trace.has(n.id);
      return {
        id: n.id,
        position: { x: c * GX, y: r * GY + offset + 34 },
        sourcePosition: Position.Right,
        targetPosition: Position.Left,
        data: { label: n.label },
        draggable: false,
        style: {
          width: W,
          background: n.id === selected ? "#2A2A28" : "#1F201E",
          color: "#E4E2DF",
          border: "1px solid #3F4944",
          borderLeft: `4px solid ${STATE_BORDER[n.state]}`,
          borderRadius: 4,
          fontSize: 11,
          lineHeight: 1.25,
          padding: "5px 8px",
          textAlign: "left" as const,
          opacity: dim ? 0.3 : 1,
          transition: "opacity 160ms cubic-bezier(0.2,0,0,1)",
        },
      };
    });
    return [...headers, ...items];
  }, [nodes, trace, selected]);

  const flowEdges: Edge[] = useMemo(
    () =>
      edges.map((e) => {
        const bad = e.type === "contradicts" || (e.type === "verified_by" && e.state === "disputed");
        const dashed = e.type === "weakens" || e.state === "inferred" || e.type === "related_to";
        const on = !trace || (trace.has(e.source) && trace.has(e.target));
        return {
          id: e.id,
          source: e.source,
          target: e.target,
          type: "default",
          animated: bad || (!!trace && on),
          style: {
            stroke: bad ? "#D97706" : e.type === "weakens" ? "#E4E2DF" : "#8BD6B6",
            strokeWidth: 1.5,
            strokeDasharray: dashed ? "5 4" : undefined,
            opacity: on ? 1 : 0.15,
          },
        };
      }),
    [edges, trace],
  );

  const sel = nodes.find((n) => n.id === selected);

  return (
    <div>
      <Legend />
      <div className="card" style={{ height: 600 }} aria-label="Evidence dependency graph">
        <ReactFlowProvider>
          <ReactFlow
            nodes={flowNodes}
            edges={flowEdges}
            fitView
            fitViewOptions={{ padding: 0.04 }}
            nodesDraggable={false}
            nodesConnectable={false}
            elementsSelectable
            minZoom={0.3}
            proOptions={{ hideAttribution: true }}
            onNodeClick={(_, n) => !n.id.startsWith("col-") && setSelected(n.id === selected ? null : n.id)}
            onPaneClick={() => setSelected(null)}
          >
            <Background color="#2A2A28" gap={24} />
          </ReactFlow>
        </ReactFlowProvider>
      </div>
      <div className="card p-4 mt-3">
        {sel ? (
          <>
            <div className="flex flex-wrap items-center gap-2 mb-1">
              <span className="font-medium">{sel.label}</span>
              <Badge kind={sel.state === "disputed" ? "contradicted" : sel.state}>
                {sel.state[0].toUpperCase() + sel.state.slice(1)}
              </Badge>
            </div>
            <p>{sel.text}</p>
            <p className="text-xs mt-2">Uncertainty: {sel.uncertainty}</p>
            <p className="text-xs">Provenance: {sel.provenance}</p>
            <p className="text-xs mt-2">
              Highlighted: the {trace ? trace.size - 1 : 0} record(s) this node depends on. Click it again to clear.
            </p>
          </>
        ) : (
          <p>Click any node to trace what it depends on. Everything else dims.</p>
        )}
      </div>
    </div>
  );
}

const TYPE_LABEL: Record<string, string> = {};

/** Filter by node type and by state. Hiding a type also hides the edges that touch it. */
export default function EvidenceGraph({ nodes, edges }: { nodes: GraphNode[]; edges: GraphEdge[] }) {
  const types = useMemo(() => Array.from(new Set(nodes.map((n) => n.type))), [nodes]);
  const [hidden, setHidden] = useState<Set<string>>(new Set());
  const [onlyDisputed, setOnlyDisputed] = useState(false);
  const shown = useMemo(() => nodes.filter((n) => !hidden.has(n.type) && (!onlyDisputed || n.state === "disputed" || n.state === "unverified")), [nodes, hidden, onlyDisputed]);
  const ids = useMemo(() => new Set(shown.map((n) => n.id)), [shown]);
  const shownEdges = useMemo(() => edges.filter((e) => ids.has(e.source) && ids.has(e.target)), [edges, ids]);
  return (
    <div>
      <fieldset className="flex flex-wrap items-center gap-3 mb-2 text-sm">
        <legend className="font-medium mb-1">Show</legend>
        {types.map((ty) => (
          <label key={ty} className="flex items-center gap-1 mb-0">
            <input type="checkbox" className="!w-auto" checked={!hidden.has(ty)}
                   onChange={() => setHidden((h) => { const n = new Set(h); if (n.has(ty)) n.delete(ty); else n.add(ty); return n; })} />
            {TYPE_LABEL[ty] ?? ty.replace(/_/g, " ")}
          </label>
        ))}
        <label className="flex items-center gap-1 mb-0">
          <input type="checkbox" className="!w-auto" checked={onlyDisputed} onChange={(e) => setOnlyDisputed(e.target.checked)} />
          Only disputed or unverified
        </label>
        <span className="text-xs">{shown.length} of {nodes.length} nodes</span>
      </fieldset>
      {shown.length === 0 ? <p className="text-sm">No node matches the filter.</p> : <GraphInner nodes={shown} edges={shownEdges} />}
    </div>
  );
}

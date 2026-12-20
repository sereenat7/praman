import Graph from "graphology";
import type { GraphEdge, GraphNode } from "./types";

/** Resolved hex colours per node role (design tokens, Design.md section 5). */
export const ROLE_COLORS: Record<string, string> = {
  asset: "#4A9EFF",
  "asset-shadow": "#F43F5E",
  api: "#22D3EE",
  "api-shadow": "#F43F5E",
  technology: "#94A3B8",
  third_party: "#A78BFA",
  advisory: "#A78BFA",
  ip: "#64748B",
  asn: "#64748B",
  "sev-critical": "#F43F5E",
  "sev-high": "#FB923C",
  "sev-medium": "#FACC15",
  "sev-low": "#38BDF8",
  other: "#94A3B8",
};

const DIMMED = "rgba(148, 163, 184, 0.15)";
const PATH_COLOR = "#F43F5E";

export function nodeColor(node: Pick<GraphNode, "color_role">): string {
  return ROLE_COLORS[node.color_role] ?? ROLE_COLORS.other!;
}

/** Deterministic initial placement (a ring per node type) so the layout is reproducible. */
export function seedPositions(nodes: GraphNode[]): Map<string, { x: number; y: number }> {
  const byType = new Map<string, GraphNode[]>();
  for (const n of nodes) byType.set(n.type, [...(byType.get(n.type) ?? []), n]);
  const positions = new Map<string, { x: number; y: number }>();
  let ring = 1;
  for (const type of [...byType.keys()].sort()) {
    const members = byType.get(type) ?? [];
    members.forEach((n, i) => {
      const angle = (2 * Math.PI * i) / Math.max(members.length, 1);
      positions.set(n.id, { x: Math.cos(angle) * ring * 10, y: Math.sin(angle) * ring * 10 });
    });
    ring += 1;
  }
  return positions;
}

export function toGraph(nodes: GraphNode[], edges: GraphEdge[]): Graph {
  const graph = new Graph({ multi: false, type: "directed" });
  const positions = seedPositions(nodes);
  for (const n of nodes) {
    const p = positions.get(n.id) ?? { x: 0, y: 0 };
    graph.addNode(n.id, {
      label: n.label,
      size: n.size,
      color: nodeColor(n),
      x: p.x,
      y: p.y,
      kind: n.type,
      environment: n.environment,
      shadow: n.is_shadow,
      kev: n.in_kev,
      baseColor: nodeColor(n),
    });
  }
  for (const e of edges) {
    if (!graph.hasNode(e.source) || !graph.hasNode(e.target)) continue;
    if (graph.hasDirectedEdge(e.source, e.target)) continue;
    graph.addDirectedEdge(e.source, e.target, {
      label: e.kind,
      size: 1,
      color: "rgba(148, 163, 184, 0.45)",
      baseColor: "rgba(148, 163, 184, 0.45)",
      kind: e.kind,
      confidence: e.confidence,
    });
  }
  return graph;
}

/** Dim everything except the path (15 percent opacity) and light the path in critical red. */
export function highlightPath(graph: Graph, nodeIds: string[]): void {
  const onPath = new Set(nodeIds);
  graph.forEachNode((id, attrs) => {
    graph.setNodeAttribute(id, "color", onPath.has(id) ? PATH_COLOR : DIMMED);
    graph.setNodeAttribute(id, "zIndex", onPath.has(id) ? 1 : 0);
    graph.setNodeAttribute(id, "label", onPath.has(id) ? attrs.label : "");
  });
  graph.forEachEdge((edge, _a, source, target) => {
    const hot = onPath.has(source) && onPath.has(target) && isConsecutive(nodeIds, source, target);
    graph.setEdgeAttribute(edge, "color", hot ? PATH_COLOR : DIMMED);
    graph.setEdgeAttribute(edge, "size", hot ? 3 : 1);
  });
}

function isConsecutive(path: string[], a: string, b: string): boolean {
  const i = path.indexOf(a);
  return i >= 0 && path[i + 1] === b;
}

export function clearHighlight(graph: Graph, labels: Map<string, string>): void {
  graph.forEachNode((id) => {
    graph.setNodeAttribute(id, "color", graph.getNodeAttribute(id, "baseColor"));
    graph.setNodeAttribute(id, "label", labels.get(id) ?? "");
    graph.setNodeAttribute(id, "zIndex", 0);
  });
  graph.forEachEdge((edge) => {
    graph.setEdgeAttribute(edge, "color", graph.getEdgeAttribute(edge, "baseColor"));
    graph.setEdgeAttribute(edge, "size", 1);
  });
}

/** `Label:name` ids are what the API accepts for ``target``. */
export function targetFor(nodeId: string): string {
  return nodeId;
}

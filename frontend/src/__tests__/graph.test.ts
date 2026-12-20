import { describe, expect, it } from "vitest";
import { clearHighlight, highlightPath, nodeColor, ROLE_COLORS, seedPositions, toGraph } from "@/lib/graph";
import type { GraphEdge, GraphNode } from "@/lib/types";

const node = (id: string, type: string, role: string, extra: Partial<GraphNode> = {}): GraphNode => ({
  id,
  label: id.split(":")[1] ?? id,
  type,
  color_role: role,
  size: 5,
  environment: null,
  is_shadow: false,
  in_kev: false,
  internet_facing: false,
  confidence: null,
  ...extra,
});

const NODES = [
  node("Asset:web.example", "asset", "asset"),
  node("Asset:db.example", "asset", "asset-shadow", { is_shadow: true }),
  node("API:/pay", "api", "api"),
  node("CVE:CVE-2026-1", "cve", "sev-critical", { in_kev: true }),
];
const EDGES: GraphEdge[] = [
  { source: "Asset:web.example", target: "Asset:db.example", kind: "TRUSTS", confidence: 0.6, evidence: "shared credentials" },
  { source: "Asset:web.example", target: "API:/pay", kind: "EXPOSES_API", confidence: null, evidence: null },
  { source: "Asset:db.example", target: "CVE:CVE-2026-1", kind: "HAS_CVE", confidence: null, evidence: null },
  { source: "Asset:web.example", target: "Asset:missing.example", kind: "TRUSTS", confidence: null, evidence: null },
];

describe("graph transform", () => {
  it("builds one node per API node and colours by design-system role", () => {
    const g = toGraph(NODES, EDGES);
    expect(g.order).toBe(4);
    expect(g.getNodeAttribute("Asset:web.example", "color")).toBe(ROLE_COLORS.asset);
    expect(g.getNodeAttribute("Asset:db.example", "color")).toBe(ROLE_COLORS["asset-shadow"]);
    expect(g.getNodeAttribute("CVE:CVE-2026-1", "color")).toBe(ROLE_COLORS["sev-critical"]);
    expect(g.getNodeAttribute("CVE:CVE-2026-1", "kev")).toBe(true);
  });

  it("drops edges whose end is not in the node set instead of failing", () => {
    expect(toGraph(NODES, EDGES).size).toBe(3);
  });

  it("does not add a duplicate directed edge", () => {
    expect(toGraph(NODES, [...EDGES, EDGES[0]!]).size).toBe(3);
  });

  it("places nodes deterministically", () => {
    const first = [...seedPositions(NODES).entries()];
    const second = [...seedPositions(NODES).entries()];
    expect(first).toEqual(second);
    expect(new Set(first.map(([, p]) => `${p.x.toFixed(3)},${p.y.toFixed(3)}`)).size).toBe(NODES.length);
  });

  it("falls back to a neutral colour for an unknown role", () => {
    expect(nodeColor({ color_role: "something-new" })).toBe(ROLE_COLORS.other);
  });
});

describe("attack path highlighting", () => {
  const path = ["Asset:web.example", "Asset:db.example", "CVE:CVE-2026-1"];

  it("lights the path in critical red and dims everything else to 15 percent", () => {
    const g = toGraph(NODES, EDGES);
    highlightPath(g, path);
    expect(g.getNodeAttribute("Asset:web.example", "color")).toBe("#F43F5E");
    expect(g.getNodeAttribute("API:/pay", "color")).toBe("rgba(148, 163, 184, 0.15)");
    expect(g.getNodeAttribute("API:/pay", "label")).toBe("");
    expect(g.getEdgeAttribute(g.edge("Asset:web.example", "Asset:db.example")!, "size")).toBe(3);
    expect(g.getEdgeAttribute(g.edge("Asset:web.example", "API:/pay")!, "color")).toBe("rgba(148, 163, 184, 0.15)");
  });

  it("restores the original look when cleared", () => {
    const g = toGraph(NODES, EDGES);
    const labels = new Map(NODES.map((n) => [n.id, n.label]));
    highlightPath(g, path);
    clearHighlight(g, labels);
    expect(g.getNodeAttribute("API:/pay", "color")).toBe(ROLE_COLORS.api);
    expect(g.getNodeAttribute("API:/pay", "label")).toBe("/pay");
    expect(g.getEdgeAttribute(g.edge("Asset:web.example", "Asset:db.example")!, "size")).toBe(1);
  });
});

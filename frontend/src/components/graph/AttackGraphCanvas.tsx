"use client";

import React, { useEffect, useMemo, useRef, useState } from "react";
import { Download, Filter, Route, Sparkles } from "lucide-react";
import { usePraman } from "@/components/providers/PramanProvider";
import type { AttackGraphResponse, EnvironmentClass, GraphNodeItem, GraphNodeKind } from "@/lib/types";

const NODE_COLORS: Record<GraphNodeKind, string> = {
  Asset: "#9B30FF",
  API: "#D946EF",
  Technology: "#A9A3BD",
  ThirdParty: "#C4A5FF",
  CVE: "#F43F5E",
  BusinessUnit: "#B44CFF",
};

export function AttackGraphCanvas({ data }: { data: AttackGraphResponse }) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const { openEvidence } = usePraman();

  const [envFilter, setEnvFilter] = useState<"ALL" | EnvironmentClass>("ALL");
  const [kevOnly, setKevOnly] = useState(false);
  const [shadowOnly, setShadowOnly] = useState(false);
  const [activePathKey, setActivePathKey] = useState<string>(data.paths[0]?.pathKey ?? "");
  const [highlightPath, setHighlightPath] = useState(true);

  const selectedPath = useMemo(
    () => data.paths.find((p) => p.pathKey === activePathKey) ?? null,
    [data.paths, activePathKey]
  );

  const filteredNodes = useMemo(() => {
    const allowedKeys = new Set<string>();
    data.nodes.forEach((n) => {
      if (envFilter !== "ALL" && n.kind === "Asset" && n.environment !== envFilter) return;
      if (kevOnly && n.kind === "CVE" && !n.inKev) return;
      if (shadowOnly && (n.kind === "Asset" || n.kind === "API") && !n.isShadow) return;
      allowedKeys.add(n.key);
    });
    return data.nodes.filter((n) => allowedKeys.has(n.key));
  }, [data.nodes, envFilter, kevOnly, shadowOnly]);

  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;

    let renderer: { kill: () => void; refresh: () => void } | null = null;
    let cancelled = false;

    async function mountSigma() {
      const [{ default: Graph }, { default: Sigma }] = await Promise.all([
        import("graphology"),
        import("sigma"),
      ]);
      if (cancelled || !container) return;

      const graph = new Graph();
      const nodeMap = new Map<string, GraphNodeItem>();
      const visibleKeys = new Set(filteredNodes.map((n) => n.key));
      const pathNodeSet = new Set(highlightPath && selectedPath ? selectedPath.nodeKeys : []);
      const pathEdgeSet = new Set(highlightPath && selectedPath ? selectedPath.edgeKeys : []);

      filteredNodes.forEach((node) => {
        nodeMap.set(node.key, node);
        const onPath = pathNodeSet.size === 0 || pathNodeSet.has(node.key);
        const baseColor = node.kind === "CVE" && !node.inKev ? "#FB923C" : NODE_COLORS[node.kind];
        const size = Math.max(8, Math.min(22, 7 + Math.log1p(node.riskScore) * 3));

        graph.addNode(node.key, {
          label: node.label,
          x: node.x,
          y: node.y,
          size: onPath ? size + 2 : size,
          color: onPath ? baseColor : "#2A223D",
        });
      });

      data.edges.forEach((edge) => {
        if (!visibleKeys.has(edge.source) || !visibleKeys.has(edge.target)) return;
        const onPath = pathEdgeSet.size === 0 || pathEdgeSet.has(edge.key);
        graph.addEdgeWithKey(edge.key, edge.source, edge.target, {
          label: edge.relation,
          size: onPath ? 2.8 : 1.1,
          color: onPath ? "#D946EF" : "#302344",
        });
      });

      const sigmaInstance = new Sigma(graph, container, {
        renderLabels: true,
        labelColor: { color: "#F8F7FF" },
        labelFont: "Inter, sans-serif",
        labelSize: 12,
        defaultEdgeColor: "#302344",
        defaultNodeColor: "#9B30FF",
        stagePadding: 95,
      });

      sigmaInstance.on("clickNode", ({ node }) => {
        const item = nodeMap.get(node);
        if (!item) return;
        openEvidence({
          title: item.label,
          subtitle: `${item.kind} • Risk ${item.riskScore}`,
          categoryLabel: `Graph ${item.kind}`,
          evidence: item.evidence,
          fqdnForEnvFeedback: item.kind === "Asset" ? item.label : undefined,
          currentEnv: item.environment,
        });
      });

      renderer = sigmaInstance;
    }

    void mountSigma();

    return () => {
      cancelled = true;
      renderer?.kill();
    };
  }, [filteredNodes, data.edges, highlightPath, selectedPath, openEvidence]);

  const exportJsonSnapshot = () => {
    const payload = {
      exportedAt: new Date().toISOString(),
      nodes: filteredNodes.map(({ key, label, kind, environment, isShadow, inKev, riskScore }) => ({
        nodeName: label,
        kind,
        environment,
        isShadow,
        inKev,
        riskScore,
        keyAlias: key,
      })),
      paths: data.paths,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "praman-attack-graph.json";
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-4">
      {/* Controls Bar */}
      <div className="cyber-card flex flex-wrap items-center justify-between gap-3 rounded-2xl p-3.5">
        <div className="flex flex-wrap items-center gap-2.5">
          <span className="inline-flex items-center gap-1.5 text-xs font-medium text-[#C4A5FF]">
            <Filter className="h-3.5 w-3.5" />
            Filters:
          </span>
          <select
            value={envFilter}
            onChange={(e) => setEnvFilter(e.target.value as "ALL" | EnvironmentClass)}
            className="rounded-lg border border-[#302344] bg-[#080810] px-2.5 py-1.5 text-xs text-[#F8F7FF] focus:border-[#B44CFF] focus:outline-none"
          >
            <option value="ALL">All Environments</option>
            <option value="Prod">Prod</option>
            <option value="UAT">UAT</option>
            <option value="Unclassified (Low Confidence)">Unclassified</option>
          </select>

          <button
            type="button"
            onClick={() => setKevOnly((v) => !v)}
            className={`rounded-lg border px-2.5 py-1.5 text-xs font-medium transition ${
              kevOnly
                ? "border-[#F43F5E]/60 bg-[#F43F5E]/20 text-[#FDA4AF]"
                : "border-[#302344] bg-[#080810] text-[#A9A3BD] hover:border-[#B44CFF]"
            }`}
          >
            KEV Only
          </button>

          <button
            type="button"
            onClick={() => setShadowOnly((v) => !v)}
            className={`rounded-lg border px-2.5 py-1.5 text-xs font-medium transition ${
              shadowOnly
                ? "border-[#D946EF]/60 bg-[#D946EF]/20 text-[#F5D0FE]"
                : "border-[#302344] bg-[#080810] text-[#A9A3BD] hover:border-[#B44CFF]"
            }`}
          >
            Shadow Only
          </button>

          <button
            type="button"
            onClick={() => setHighlightPath((v) => !v)}
            className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition ${
              highlightPath
                ? "border-[#B44CFF]/65 bg-[#9B30FF]/25 text-[#F8F7FF] shadow-[0_0_16px_-4px_rgba(177,65,255,0.5)]"
                : "border-[#302344] bg-[#080810] text-[#A9A3BD]"
            }`}
          >
            <Route className="h-3.5 w-3.5 text-[#D946EF]" />
            Highlight Attack Path
          </button>
        </div>

        <button
          type="button"
          onClick={exportJsonSnapshot}
          className="btn-cyber-secondary inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium"
        >
          <Download className="h-3.5 w-3.5" />
          Export Graph JSON
        </button>
      </div>

      {/* Main Canvas + AI Attack Path Narrator */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <div className="cyber-card relative overflow-hidden rounded-2xl xl:col-span-8">
          {/* Legend */}
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#302344] bg-[#10101D]/90 px-4 py-2.5">
            <div className="flex flex-wrap items-center gap-3 text-[11px] text-[#A9A3BD]">
              {(Object.keys(NODE_COLORS) as GraphNodeKind[]).map((kind) => (
                <span key={kind} className="inline-flex items-center gap-1.5">
                  <span className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: NODE_COLORS[kind] }} />
                  {kind}
                </span>
              ))}
            </div>
            <span className="text-[11px] text-[#C4A5FF]">Sigma.js WebGL · Click any node for Evidence</span>
          </div>

          <div
            ref={containerRef}
            className="h-[480px] w-full bg-[#080810]"
            aria-label="Interactive WebGL attack surface graph"
          />
        </div>

        {/* Multi-Hop Attack Paths Sidebar */}
        <div className="space-y-3 xl:col-span-4">
          <div className="cyber-card rounded-2xl p-4">
            <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-[#D946EF]">
              <Sparkles className="h-4 w-4" />
              Neo4j Multi-Hop Attack Paths (T4.2)
            </div>
            <p className="mt-1 text-xs text-[#A9A3BD]">
              Select a traced attack path to illuminate reachable blast radius and inspect Private-VPC AI narration.
            </p>

            <div className="mt-4 space-y-2.5">
              {data.paths.map((p) => {
                const selected = p.pathKey === activePathKey;
                return (
                  <button
                    key={p.pathKey}
                    type="button"
                    onClick={() => {
                      setActivePathKey(p.pathKey);
                      setHighlightPath(true);
                    }}
                    className={`w-full rounded-xl border p-3.5 text-left transition ${
                      selected
                        ? "border-[#B44CFF] bg-[#1C1830] shadow-[0_0_24px_-8px_rgba(177,65,255,0.55)]"
                        : "border-[#302344] bg-[#10101D] hover:border-[#9B30FF]/60"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-[11px] text-[#C4A5FF]">{p.hops} hops</span>
                      <span className="rounded bg-[#F43F5E]/18 px-2 py-0.5 font-mono text-[11px] font-semibold text-[#FDA4AF] tabular-nums">
                        Risk {p.maxRiskScore} · P={(p.pathProbability * 100).toFixed(0)}%
                      </span>
                    </div>
                    <p className="mt-1.5 text-xs font-semibold text-[#F8F7FF]">{p.title}</p>
                    <p className="mt-1.5 text-xs leading-relaxed text-[#A9A3BD]">{p.narrative}</p>
                  </button>
                );
              })}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

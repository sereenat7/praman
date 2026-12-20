"use client";

import forceAtlas2 from "graphology-layout-forceatlas2";
import { Download, Filter, Route, Sparkles } from "lucide-react";
import React, { useEffect, useMemo, useRef, useState } from "react";
import Sigma from "sigma";
import { usePraman } from "@/components/providers/PramanProvider";
import { clearHighlight, highlightPath, toGraph } from "@/lib/graph";
import type { GraphResponse } from "@/lib/types";
import { useApi } from "@/lib/useApi";

type Env = "" | "Prod" | "UAT" | "Dev" | "Test";

export function AttackGraphCanvas() {
  const { openEvidence } = usePraman();
  const [environment, setEnvironment] = useState<Env>("");
  const [kevOnly, setKevOnly] = useState(false);
  const [target, setTarget] = useState<string | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const [rendererError, setRendererError] = useState<string | null>(null);
  const container = useRef<HTMLDivElement | null>(null);
  const sigmaRef = useRef<Sigma | null>(null);

  const query = new URLSearchParams();
  if (environment) query.set("environment", environment);
  if (kevOnly) query.set("kev_only", "true");
  const base = useApi<GraphResponse>(`/graph/attack-paths?${query.toString()}`);
  const traced = useApi<GraphResponse>(target ? `/graph/attack-paths?target=${encodeURIComponent(target)}&${query.toString()}` : null);

  const graph = useMemo(() => (base.data ? toGraph(base.data.nodes, base.data.edges) : null), [base.data]);
  const labels = useMemo(() => new Map((base.data?.nodes ?? []).map((n) => [n.id, n.label])), [base.data]);
  const path = traced.data?.path ?? null;

  useEffect(() => {
    if (!graph || !container.current) return;
    if (graph.order > 1) forceAtlas2.assign(graph, { iterations: 120, settings: forceAtlas2.inferSettings(graph) });
    let sigma: Sigma;
    try {
      sigma = new Sigma(graph, container.current, {
        renderEdgeLabels: false,
        labelColor: { color: "#A9A3BD" },
        defaultEdgeType: "arrow",
        labelDensity: 0.6,
        zIndex: true,
      });
    } catch (error) {
      const message = error instanceof Error ? error.message : "WebGL is unavailable";
      queueMicrotask(() => setRendererError(message));
      return;
    }
    sigma.on("clickNode", ({ node }) => setSelected(node));
    sigma.on("clickStage", () => setSelected(null));
    sigmaRef.current = sigma;
    return () => {
      sigma.kill();
      sigmaRef.current = null;
    };
  }, [graph]);

  useEffect(() => {
    if (!graph) return;
    if (path) highlightPath(graph, path.node_ids);
    else clearHighlight(graph, labels);
    sigmaRef.current?.refresh();
  }, [graph, path, labels]);

  const inspect = () => {
    const node = base.data?.nodes.find((n) => n.id === selected);
    if (!node) return;
    const incident = (base.data?.edges ?? []).filter((e) => e.source === selected || e.target === selected);
    openEvidence({
      title: node.label,
      subtitle: `${node.type.replaceAll("_", " ")}${node.environment ? ` · ${node.environment}` : ""}`,
      categoryLabel: "Graph node",
      confidence: node.confidence === null ? null : String(node.confidence),
      facts: [
        ["Internet-facing", node.internet_facing ? "Yes" : "No"],
        ["Shadow", node.is_shadow ? "Yes" : "No"],
        ["KEV", node.in_kev ? "Yes" : "No"],
      ],
      evidence: incident.map((e) => ({
        source: e.kind,
        kind: "relationship",
        value: `${labels.get(e.source)} → ${labels.get(e.target)}${e.evidence ? `: ${e.evidence}` : ""}`,
        reference: e.confidence === null ? null : `confidence ${Number(e.confidence).toFixed(2)}`,
        observed_at: null,
      })),
    });
  };

  return (
    <div className="space-y-4">
      <div className="cyber-card flex flex-wrap items-end gap-3 rounded-2xl p-3.5">
        <label className="text-[11px] text-[#C4A5FF]">
          <span className="flex items-center gap-1"><Filter className="h-3 w-3" />Environment</span>
          <select value={environment} onChange={(e) => setEnvironment(e.target.value as Env)} className="mt-1 block rounded-lg border border-[#302344] bg-[#080810] px-2 py-1.5 text-xs text-[#F8F7FF]">
            <option value="">All</option>
            {["Prod", "UAT", "Dev", "Test"].map((x) => <option key={x}>{x}</option>)}
          </select>
        </label>
        <label className="flex items-center gap-1.5 text-xs text-[#A9A3BD]">
          <input type="checkbox" checked={kevOnly} onChange={(e) => setKevOnly(e.target.checked)} /> KEV only
        </label>
        <button type="button" disabled={!selected} onClick={() => setTarget(selected)} className="btn-cyber-secondary inline-flex items-center gap-1.5 rounded-xl px-3 py-2 text-xs font-medium disabled:opacity-40">
          <Route className="h-3.5 w-3.5" />Highlight shortest attack path
        </button>
        {target && (
          <button type="button" onClick={() => setTarget(null)} className="btn-cyber-secondary rounded-xl px-3 py-2 text-xs font-medium">Clear path</button>
        )}
        <button type="button" disabled={!selected} onClick={inspect} className="btn-cyber-secondary rounded-xl px-3 py-2 text-xs font-medium disabled:opacity-40">Inspect node evidence</button>
        <button
          type="button"
          onClick={() => {
            const link = document.createElement("a");
            link.href = URL.createObjectURL(new Blob([JSON.stringify({ nodes: base.data?.nodes ?? [], edges: base.data?.edges ?? [] }, null, 1)], { type: "application/json" }));
            link.download = "attack-surface-graph.json";
            link.click();
            URL.revokeObjectURL(link.href);
          }}
          className="btn-cyber-secondary ml-auto inline-flex items-center gap-1.5 rounded-xl px-3 py-2 text-xs font-medium"
        >
          <Download className="h-3.5 w-3.5" />Export JSON
        </button>
      </div>

      {base.loading && !base.data && <p className="text-sm text-[#A9A3BD]">Loading the graph…</p>}
      {base.error && !base.data && <p role="alert" className="text-sm text-[#FDA4AF]">{base.error}</p>}
      {rendererError && <p role="alert" className="text-sm text-[#FDA4AF]">The WebGL renderer could not start: {rendererError}</p>}

      <div
        ref={container}
        data-testid="graph-canvas"
        data-nodes={graph?.order ?? 0}
        data-edges={graph?.size ?? 0}
        className="cyber-card h-[560px] rounded-2xl"
        style={{ background: "#080810" }}
      />
      <p className="text-[11px] text-[#7B7494]" data-testid="graph-legend">
        Violet asset · red shadow · magenta API · grey technology · lilac third party · CVE coloured by SSVC tier. Leads never appear here.
      </p>

      {path && (
        <section className="cyber-card rounded-2xl p-5" data-testid="path-narrative">
          <h2 className="flex items-center gap-2 text-sm font-semibold text-[#F8F7FF]">
            Attack path
            {path.narrative.generated_by === "llm" && (
              <span className="inline-flex items-center gap-1 rounded-full border border-[#B44CFF]/45 px-2 py-0.5 text-[11px] text-[#C4A5FF]"><Sparkles className="h-3 w-3" />AI narrative</span>
            )}
          </h2>
          <p className="mt-2 text-sm text-[#F8F7FF]">{path.narrative.summary}</p>
          <ol className="mt-2 list-decimal space-y-1 pl-5 text-[13px] text-[#A9A3BD]">
            {path.steps.map((s, i) => <li key={s.src_id + s.dst_id}>{path.narrative.steps[i] ?? `${s.src} → ${s.dst}`}</li>)}
          </ol>
        </section>
      )}
      {traced.data && !path && target && <p className="text-sm text-[#A9A3BD]">No path from an internet-facing asset reaches this node.</p>}
    </div>
  );
}

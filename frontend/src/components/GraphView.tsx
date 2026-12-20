"use client";

import forceAtlas2 from "graphology-layout-forceatlas2";
import Sigma from "sigma";
import { useEffect, useMemo, useRef, useState } from "react";
import { ConfidenceMeter } from "@/components/ConfidenceMeter";
import { Drawer, Section } from "@/components/Drawer";
import { clearHighlight, highlightPath, toGraph } from "@/lib/graph";
import type { GraphResponse } from "@/lib/types";
import { useApi } from "@/lib/useApi";

type Env = "" | "Prod" | "UAT" | "Dev" | "Test";

export function GraphView() {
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
  const base = useApi<GraphResponse>(`graph/attack-paths?${query.toString()}`);
  const traced = useApi<GraphResponse>(target ? `graph/attack-paths?target=${encodeURIComponent(target)}&${query.toString()}` : null);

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
        labelColor: { color: "#94A3B8" },
        defaultEdgeType: "arrow",
        labelDensity: 0.6,
        zIndex: true,
      });
    } catch (error) {
      // WebGL is required; report it instead of leaving a blank canvas.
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

  const node = base.data?.nodes.find((n) => n.id === selected) ?? null;
  const incident = (base.data?.edges ?? []).filter((e) => e.source === selected || e.target === selected);

  return (
    <div>
      <div className="mb-3 flex flex-wrap items-end gap-3">
        <label className="text-xs text-ink-2">
          Environment
          <select value={environment} onChange={(e) => setEnvironment(e.target.value as Env)} className="mt-1 block rounded border border-line bg-surface px-2 py-1 text-[13px]">
            <option value="">All</option>
            {["Prod", "UAT", "Dev", "Test"].map((x) => <option key={x}>{x}</option>)}
          </select>
        </label>
        <label className="flex items-center gap-1 text-xs text-ink-2">
          <input type="checkbox" checked={kevOnly} onChange={(e) => setKevOnly(e.target.checked)} /> KEV only
        </label>
        <button
          type="button"
          disabled={!selected}
          onClick={() => setTarget(selected)}
          className="rounded border border-line px-3 py-1 text-[13px] hover:bg-elevated disabled:opacity-40"
        >
          Highlight shortest attack path
        </button>
        {target && (
          <button type="button" onClick={() => setTarget(null)} className="rounded border border-line px-3 py-1 text-[13px] hover:bg-elevated">
            Clear path
          </button>
        )}
        <button
          type="button"
          onClick={() => {
            const sigma = sigmaRef.current;
            if (!sigma) return;
            const link = document.createElement("a");
            link.href = URL.createObjectURL(
              new Blob([JSON.stringify({ nodes: base.data?.nodes ?? [], edges: base.data?.edges ?? [] }, null, 1)], { type: "application/json" }),
            );
            link.download = "attack-surface-graph.json";
            link.click();
            URL.revokeObjectURL(link.href);
          }}
          className="ml-auto rounded border border-line px-3 py-1 text-[13px] hover:bg-elevated"
        >
          Export JSON
        </button>
      </div>
      {base.loading && <p className="text-ink-2">Loading the graph…</p>}
      {base.error && <p role="alert" className="text-critical">{base.error}</p>}
      {rendererError && <p role="alert" className="text-critical">The WebGL renderer could not start: {rendererError}</p>}
      <div
        ref={container}
        data-testid="graph-canvas"
        data-nodes={graph?.order ?? 0}
        data-edges={graph?.size ?? 0}
        className="h-[560px] rounded border border-line"
        style={{ background: "var(--bg-canvas)" }}
      />
      <p className="mt-2 text-xs text-ink-3" data-testid="graph-legend">
        Blue asset · red ring shadow · cyan API · slate technology · violet third party · CVE coloured by SSVC tier
      </p>
      {path && (
        <section className="mt-4 rounded border border-line bg-surface p-4" data-testid="path-narrative">
          <h2 className="mb-1 font-semibold">
            Attack path{" "}
            {path.narrative.generated_by === "llm" && <span className="rounded border border-ai px-1.5 text-xs text-ai">✦ AI narrative</span>}
          </h2>
          <p className="text-[13px]">{path.narrative.summary}</p>
          <ol className="mt-2 list-decimal pl-5 text-[13px]">
            {path.steps.map((s, i) => (
              <li key={s.src_id + s.dst_id}>{path.narrative.steps[i] ?? `${s.src} → ${s.dst}`}</li>
            ))}
          </ol>
        </section>
      )}
      {traced.data && !path && target && <p className="mt-2 text-ink-2">No path from an internet-facing asset reaches this node.</p>}
      <Drawer open={node !== null} title={node?.label ?? ""} onClose={() => setSelected(null)}>
        {node && (
          <>
            <Section title="Node">
              <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-[13px]">
                <dt className="text-ink-2">Type</dt><dd>{node.type.replaceAll("_", " ")}</dd>
                <dt className="text-ink-2">Environment</dt><dd>{node.environment ?? "—"}</dd>
                <dt className="text-ink-2">Internet-facing</dt><dd>{node.internet_facing ? "Yes" : "No"}</dd>
                <dt className="text-ink-2">Shadow</dt><dd>{node.is_shadow ? "Yes" : "No"}</dd>
                <dt className="text-ink-2">KEV</dt><dd>{node.in_kev ? "Yes" : "No"}</dd>
              </dl>
              {node.confidence !== null && <div className="mt-2"><ConfidenceMeter value={node.confidence} /></div>}
            </Section>
            <Section title="Relationships and their evidence">
              {incident.length === 0 ? <p className="text-ink-2">No relationships in the current view.</p> : (
                <ul className="text-[13px]">
                  {incident.map((e) => (
                    <li key={`${e.source}|${e.target}|${e.kind}`} className="mb-2 rounded border border-line bg-canvas p-2">
                      <div className="mono text-xs">{labels.get(e.source)} → {labels.get(e.target)}</div>
                      <div className="text-xs text-ink-2">{e.kind}{e.confidence !== null ? ` · confidence ${Number(e.confidence).toFixed(2)}` : ""}</div>
                      {e.evidence && <div className="mt-1 text-xs">{e.evidence}</div>}
                    </li>
                  ))}
                </ul>
              )}
            </Section>
          </>
        )}
      </Drawer>
    </div>
  );
}

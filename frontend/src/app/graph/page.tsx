"use client";

import dynamic from "next/dynamic";
import React from "react";
import { DataState } from "@/components/ui/DataState";
import { useApi } from "@/lib/useApi";
import type { PlatformHealth } from "@/lib/types";

/** Sigma needs WebGL, which only exists in the browser: never render the graph on the server. */
const AttackGraphCanvas = dynamic(() => import("@/components/graph/AttackGraphCanvas").then((m) => m.AttackGraphCanvas), {
  ssr: false,
  loading: () => <p className="text-sm text-[#A9A3BD]">Starting the WebGL renderer…</p>,
});

export default function GraphPage() {
  // The health call also confirms the session is valid before the graph is requested.
  const gate = useApi<Record<string, unknown> & Partial<PlatformHealth>>("/health");
  return (
    <div className="space-y-5">
      <header>
        <span className="inline-flex rounded-full border border-[#9B30FF]/40 bg-[#151323] px-3 py-1 text-[11px] font-medium text-[#C4A5FF]">Sigma.js · WebGL · Neo4j</span>
        <h1 className="mt-2.5 text-2xl font-semibold tracking-tight text-[#F8F7FF]">Attack Surface Graph</h1>
        <p className="mt-1 text-sm text-[#A9A3BD]">Assets, APIs, technologies, vendors and CVEs. Click a node, then trace the shortest path from the internet.</p>
      </header>
      <DataState state={gate}>{() => <AttackGraphCanvas />}</DataState>
    </div>
  );
}

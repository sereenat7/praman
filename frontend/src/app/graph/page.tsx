"use client";

import React, { useEffect, useState } from "react";
import { Network } from "lucide-react";
import { AttackGraphCanvas } from "@/components/graph/AttackGraphCanvas";
import { usePraman } from "@/components/providers/PramanProvider";
import { getAttackGraph } from "@/lib/api";
import { PREVIEW_GRAPH } from "@/lib/previewData";
import type { AttackGraphResponse } from "@/lib/types";

export default function AttackGraphPage() {
  const { role } = usePraman();
  const [graphData, setGraphData] = useState<AttackGraphResponse>(PREVIEW_GRAPH);

  useEffect(() => {
    let active = true;
    void getAttackGraph(role).then((res) => {
      if (active) setGraphData(res.data);
    });
    return () => {
      active = false;
    };
  }, [role]);

  return (
    <div className="space-y-5">
      <div>
        <div className="inline-flex items-center gap-2 rounded-full border border-[#9B30FF]/40 bg-[#151323] px-3 py-1 text-[11px] font-medium text-[#C4A5FF]">
          <Network className="h-3.5 w-3.5 text-[#D946EF]" />
          Neo4j + Sigma.js WebGL Engine (T6.2)
        </div>
        <h1 className="mt-2.5 text-2xl font-semibold tracking-tight text-[#F8F7FF]">
          Interactive Attack-Surface & Supply-Chain Graph
        </h1>
        <p className="mt-1 text-sm text-[#A9A3BD]">
          Explore how external assets connect through APIs, runtimes, and third-party vendors to exploitable CVEs.
        </p>
      </div>

      <AttackGraphCanvas data={graphData} />
    </div>
  );
}

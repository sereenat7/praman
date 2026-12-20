"use client";

import React from "react";
import { FileDiff } from "lucide-react";
import { DataState } from "@/components/ui/DataState";
import type { DiffChange } from "@/lib/types";
import { useApi } from "@/lib/useApi";

const STYLE = {
  ADDED: { color: "#10B981", icon: "＋" },
  REMOVED: { color: "#FB923C", icon: "－" },
  MODIFIED: { color: "#22D3EE", icon: "≠" },
} as const;

export default function DiffsPage() {
  const state = useApi<{ run: string; changes: DiffChange[]; count: number }>("/diffs/latest");
  return (
    <div className="space-y-5">
      <header>
        <span className="inline-flex items-center gap-1.5 rounded-full border border-[#9B30FF]/40 bg-[#151323] px-3 py-1 text-[11px] font-medium text-[#C4A5FF]"><FileDiff className="h-3 w-3" />Immutable snapshots</span>
        <h1 className="mt-2.5 text-2xl font-semibold tracking-tight text-[#F8F7FF]">Snapshot Diffs</h1>
        <p className="mt-1 text-sm text-[#A9A3BD]">Structural changes against the previous completed run; each change is also sent to the SIEM webhook.</p>
      </header>
      <DataState state={state}>
        {(d) => (
          <div className="cyber-card overflow-hidden rounded-2xl">
            <p className="border-b border-[#302344] px-4 py-3 text-xs text-[#A9A3BD]">Run {d.run} · {d.count} change(s)</p>
            {d.changes.length === 0 ? (
              <p className="px-4 py-10 text-center text-sm text-[#A9A3BD]">No structural changes against the previous run.</p>
            ) : (
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-[#302344] bg-[#10101D] text-[11px] font-semibold uppercase tracking-wider text-[#C4A5FF]">
                    <th className="px-4 py-3">Change</th><th className="px-4 py-3">Entity type</th><th className="px-4 py-3">Entity</th><th className="px-4 py-3">What changed</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#302344]/65">
                  {d.changes.map((c) => (
                    <tr key={`${c.entity_type}|${c.change}|${c.entity}`}>
                      <td className="px-4 py-3">
                        <span className="rounded-full px-2.5 py-0.5" style={{ color: STYLE[c.change].color, border: `1px solid ${STYLE[c.change].color}66` }}>
                          <span aria-hidden="true">{STYLE[c.change].icon}</span> {c.change}
                        </span>
                      </td>
                      <td className="px-4 py-3 text-[#A9A3BD]">{c.entity_type.replaceAll("_", " ")}</td>
                      <td className="px-4 py-3 font-mono">{c.entity}</td>
                      <td className="px-4 py-3">
                        {c.changed_fields?.map((f) => (
                          <p key={f}><span className="text-[#A9A3BD]">{f}:</span> <span className="font-mono">{JSON.stringify(c.before?.[f])}</span> → <span className="font-mono">{JSON.stringify(c.after?.[f])}</span></p>
                        )) ?? <span className="text-[#7B7494]">—</span>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}
      </DataState>
    </div>
  );
}

"use client";

import React, { useState } from "react";
import { usePraman } from "@/components/providers/PramanProvider";
import { ConfidenceMeter, LeadBadge } from "@/components/ui/Badges";
import { DataState } from "@/components/ui/DataState";
import { post } from "@/lib/api";
import { formatTime } from "@/lib/format";
import type { Lead } from "@/lib/types";
import { useApi } from "@/lib/useApi";

export default function LeadsPage() {
  const { role } = usePraman();
  const state = useApi<{ leads: Lead[]; count: number }>("/leads");
  const [message, setMessage] = useState<string | null>(null);

  const decide = async (lead: Lead, status: "CORROBORATED" | "DISMISSED") => {
    try {
      const result = await post<{ detail: string }>(`/leads/${encodeURIComponent(lead.lead_ref)}/status`, { status });
      setMessage(result.detail);
      state.reload();
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "The action failed");
    }
  };

  return (
    <div className="space-y-5">
      <header>
        <span className="inline-flex rounded-full border border-[#9B30FF]/40 bg-[#151323] px-3 py-1 text-[11px] font-medium text-[#C4A5FF]">Workstream B · lawful, passive</span>
        <h1 className="mt-2.5 text-2xl font-semibold tracking-tight text-[#F8F7FF]">Threat & Leak Leads</h1>
        <p className="mt-1 text-sm text-[#A9A3BD]">Every match is an uncorroborated lead. It never affects a score until an analyst corroborates it. Secrets appear only as redacted previews.</p>
      </header>
      {message && <p role="status" className="text-xs text-[#C4A5FF]">{message}</p>}
      <DataState state={state}>
        {(d) =>
          d.leads.length === 0 ? (
            <p className="cyber-card rounded-2xl p-6 text-sm text-[#A9A3BD]">No leads matched the monitored terms.</p>
          ) : (
            <div className="cyber-card overflow-x-auto rounded-2xl">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-[#302344] bg-[#10101D] text-[11px] font-semibold uppercase tracking-wider text-[#C4A5FF]">
                    {["Status", "Source", "Type", "Matched term", "Observed", "Collected", "Confidence", "Redacted excerpt", "Analyst"].map((h) => <th key={h} className="px-4 py-3 whitespace-nowrap">{h}</th>)}
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#302344]/65">
                  {d.leads.map((l) => (
                    <tr key={l.lead_ref}>
                      <td className="px-4 py-3"><LeadBadge status={l.status} /></td>
                      <td className="px-4 py-3 font-mono">{l.source}</td>
                      <td className="px-4 py-3">{l.lead_type.replaceAll("_", " ")}</td>
                      <td className="px-4 py-3 font-mono">{l.matched_term}</td>
                      <td className="px-4 py-3 whitespace-nowrap">{formatTime(l.observed_at)}</td>
                      <td className="px-4 py-3 whitespace-nowrap">{formatTime(l.collected_at)}</td>
                      <td className="px-4 py-3"><ConfidenceMeter value={l.confidence} /></td>
                      <td className="max-w-[260px] px-4 py-3 text-[#A9A3BD]">{l.excerpt}</td>
                      <td className="px-4 py-3">
                        {role !== "auditor" && l.status === "LEAD_UNCORROBORATED" ? (
                          <span className="flex gap-1.5">
                            <button type="button" onClick={() => void decide(l, "CORROBORATED")} className="btn-cyber-secondary rounded-lg px-2 py-1 text-[11px]">Corroborate</button>
                            <button type="button" onClick={() => void decide(l, "DISMISSED")} className="btn-cyber-secondary rounded-lg px-2 py-1 text-[11px]">Dismiss</button>
                          </span>
                        ) : <span className="text-[#7B7494]">—</span>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )
        }
      </DataState>
    </div>
  );
}

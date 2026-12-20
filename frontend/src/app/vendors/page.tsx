"use client";

import React, { useState } from "react";
import { usePraman } from "@/components/providers/PramanProvider";
import { ConfidenceMeter } from "@/components/ui/Badges";
import { DataState } from "@/components/ui/DataState";
import { post } from "@/lib/api";
import { formatTime } from "@/lib/format";
import type { Advisory } from "@/lib/types";
import { useApi } from "@/lib/useApi";

const STATUSES = ["OPEN", "IN_PROGRESS", "VENDOR_FIXED", "MITIGATED", "RISK_ACCEPTED", "CLOSED"] as const;
const CRIT: Record<string, string> = { critical: "#F43F5E", high: "#FB923C", medium: "#FACC15", low: "#38BDF8" };

export default function VendorsPage() {
  const { role } = usePraman();
  const state = useApi<{ advisories: Advisory[]; count: number }>("/vendors/advisories");
  const [message, setMessage] = useState<string | null>(null);

  const move = async (adv: Advisory, status: string) => {
    try {
      const result = await post<{ detail: string }>(`/vendors/advisories/${encodeURIComponent(adv.advisory_ref)}/status`, { status });
      setMessage(result.detail);
      state.reload();
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "The action failed");
    }
  };

  return (
    <div className="space-y-5">
      <header>
        <span className="inline-flex rounded-full border border-[#9B30FF]/40 bg-[#151323] px-3 py-1 text-[11px] font-medium text-[#C4A5FF]">Workstream E · CSAF, RSS, status pages</span>
        <h1 className="mt-2.5 text-2xl font-semibold tracking-tight text-[#F8F7FF]">Vendor Advisories</h1>
        <p className="mt-1 text-sm text-[#A9A3BD]">Grouped by vendor, ordered by the bank&apos;s vendor criticality tier, with remediation status history.</p>
      </header>
      {message && <p role="status" className="text-xs text-[#C4A5FF]">{message}</p>}
      <DataState state={state}>
        {(d) => {
          const byVendor = new Map<string, Advisory[]>();
          for (const a of d.advisories) byVendor.set(a.vendor, [...(byVendor.get(a.vendor) ?? []), a]);
          if (byVendor.size === 0) return <p className="cyber-card rounded-2xl p-6 text-sm text-[#A9A3BD]">No vendor advisories were collected.</p>;
          return (
            <>
              {[...byVendor.entries()].map(([vendor, items]) => {
                const color = CRIT[items[0]?.vendor_criticality ?? "low"] ?? "#A9A3BD";
                return (
                  <section key={vendor} className="space-y-3">
                    <h2 className="flex items-center gap-2 text-base font-semibold text-[#F8F7FF]">
                      {vendor}
                      <span className="rounded-full px-2.5 py-0.5 text-xs capitalize" style={{ color, border: `1px solid ${color}66`, background: `${color}1f` }}>{items[0]?.vendor_criticality} criticality</span>
                    </h2>
                    {items.map((a) => (
                      <article key={a.advisory_ref} className="cyber-card rounded-2xl p-5">
                        <div className="flex flex-wrap items-start justify-between gap-2">
                          <h3 className="text-sm font-medium text-[#F8F7FF]"><span className="mr-2 font-mono text-xs text-[#C4A5FF]">{a.advisory_id}</span>{a.title}</h3>
                          <span className="rounded-full border border-[#302344] bg-[#080810] px-2.5 py-0.5 text-[11px]">{a.status.replaceAll("_", " ")}</span>
                        </div>
                        <p className="mt-1 text-[13px] text-[#A9A3BD]">{a.summary}</p>
                        <dl className="mt-3 grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-[13px]">
                          <dt className="text-[#A9A3BD]">Linked CVEs</dt><dd className="font-mono text-xs">{a.cves.join(", ") || "none"}</dd>
                          <dt className="text-[#A9A3BD]">Affected technologies</dt><dd className="font-mono text-xs">{a.affected_technologies.join(", ") || "none identified"}</dd>
                          <dt className="text-[#A9A3BD]">Source · published</dt><dd className="text-xs">{a.source} · {formatTime(a.published_at)} · signature {a.signature_valid ? "verified" : "not verified"}</dd>
                          <dt className="text-[#A9A3BD]">Confidence</dt><dd><ConfidenceMeter value={a.confidence} /></dd>
                        </dl>
                        {a.history.length > 0 && (
                          <ul className="mt-3 border-t border-[#302344] pt-2 text-[11px] text-[#A9A3BD]">
                            {a.history.map((h) => <li key={h.at}>{formatTime(h.at)} · {h.state.replaceAll("_", " ")} by {h.actor}{h.note ? `: ${h.note}` : ""}</li>)}
                          </ul>
                        )}
                        {role !== "auditor" && (
                          <label className="mt-3 block text-[11px] text-[#A9A3BD]">
                            Move to
                            <select value="" onChange={(e) => e.target.value && void move(a, e.target.value)} aria-label={`Change status of ${a.advisory_id}`} className="ml-2 rounded-lg border border-[#302344] bg-[#080810] px-2 py-1 text-xs">
                              <option value="">Choose status…</option>
                              {STATUSES.filter((s) => s !== a.status).map((s) => <option key={s} value={s}>{s.replaceAll("_", " ")}</option>)}
                            </select>
                          </label>
                        )}
                      </article>
                    ))}
                  </section>
                );
              })}
            </>
          );
        }}
      </DataState>
    </div>
  );
}

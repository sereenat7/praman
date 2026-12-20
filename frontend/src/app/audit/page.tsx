"use client";

import React from "react";
import { Download } from "lucide-react";
import { DataState } from "@/components/ui/DataState";
import { download } from "@/lib/api";
import { formatTime } from "@/lib/format";
import type { AuditRow } from "@/lib/types";
import { useApi } from "@/lib/useApi";

export default function AuditPage() {
  const state = useApi<{ total: number; logs: AuditRow[] }>("/audit/logs?limit=200");
  const denied = state.error?.includes("not permitted");
  return (
    <div className="space-y-5">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <span className="inline-flex rounded-full border border-[#9B30FF]/40 bg-[#151323] px-3 py-1 text-[11px] font-medium text-[#C4A5FF]">RBI compliance · append-only</span>
          <h1 className="mt-2.5 text-2xl font-semibold tracking-tight text-[#F8F7FF]">Audit & Policy Logs</h1>
          <p className="mt-1 text-sm text-[#A9A3BD]">The immutable ledger of policy decisions and analyst actions.</p>
        </div>
        <button type="button" onClick={() => void download("/audit/logs?limit=1000&format=csv", "audit_logs.csv")} className="btn-cyber-secondary inline-flex items-center gap-1.5 rounded-xl px-3.5 py-2 text-xs font-medium">
          <Download className="h-3.5 w-3.5" />Export CSV
        </button>
      </header>
      {denied ? (
        <p role="alert" className="cyber-card rounded-2xl p-6 text-sm text-[#FDA4AF]">Your role cannot read the audit ledger. It is available to admins and auditors.</p>
      ) : (
        <DataState state={state}>
          {(d) => (
            <div className="cyber-card overflow-x-auto rounded-2xl">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-[#302344] bg-[#10101D] text-[11px] font-semibold uppercase tracking-wider text-[#C4A5FF]">
                    {["Time", "Actor", "Role", "Action", "Resource", "Policy enforced"].map((h) => <th key={h} className="px-4 py-3">{h}</th>)}
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#302344]/65">
                  {d.logs.map((r) => (
                    <tr key={`${r.at}|${r.action}|${r.resource}`}>
                      <td className="px-4 py-2.5 whitespace-nowrap">{formatTime(r.at)}</td>
                      <td className="px-4 py-2.5">{r.actor}</td>
                      <td className="px-4 py-2.5">{r.role}</td>
                      <td className="px-4 py-2.5 font-mono">{r.action}</td>
                      <td className="max-w-[320px] truncate px-4 py-2.5 font-mono">{r.resource}</td>
                      <td className="px-4 py-2.5">{r.policy_enforced ? "Yes" : "No"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </DataState>
      )}
    </div>
  );
}

"use client";

import React, { useEffect, useState } from "react";
import { Download, Lock, ScrollText, ShieldCheck } from "lucide-react";
import { usePraman } from "@/components/providers/PramanProvider";
import { getAuditLogs } from "@/lib/api";
import { PREVIEW_AUDIT_LOGS } from "@/lib/previewData";
import type { AuditLogRecord } from "@/lib/types";

export default function AuditLogsPage() {
  const { role } = usePraman();
  const [logs, setLogs] = useState<AuditLogRecord[]>(PREVIEW_AUDIT_LOGS);

  useEffect(() => {
    let active = true;
    void getAuditLogs(role).then((res) => {
      if (active) setLogs(res.data);
    });
    return () => {
      active = false;
    };
  }, [role]);

  const exportAuditJson = () => {
    const blob = new Blob([JSON.stringify(logs, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "praman-rbi-audit-logs.json";
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <span className="inline-flex items-center gap-1.5 rounded-full border border-[#10B981]/40 bg-[#10B981]/10 px-3 py-1 text-[11px] font-medium text-[#6EE7B7]">
            <Lock className="h-3.5 w-3.5" />
            Append-Only RBI Audit Ledger
          </span>
          <h1 className="mt-2.5 text-2xl font-semibold tracking-tight text-[#F8F7FF]">
            Audit & <code className="font-mono text-[#D946EF]">TARGET_POLICY</code> Enforcement Logs
          </h1>
          <p className="mt-1 text-sm text-[#A9A3BD]">
            Every passive allow, active-module block, webhook dispatch, and RBAC export recorded with policy SHA-256 hash.
          </p>
        </div>

        <button
          type="button"
          onClick={exportAuditJson}
          disabled={role === "analyst"}
          className="btn-cyber-secondary inline-flex items-center gap-1.5 rounded-xl px-3.5 py-2 text-xs font-medium disabled:opacity-45"
          title={role === "analyst" ? "Auditor or Admin role required for RBI ledger export" : "Export audit ledger JSON"}
        >
          <Download className="h-3.5 w-3.5" />
          Export Audit JSON
        </button>
      </div>

      {role === "analyst" && (
        <div className="rounded-xl border border-[#FACC15]/35 bg-[#FACC15]/10 px-4 py-2.5 text-xs text-[#FDE047]">
          RBAC Notice: Full ledger export (`GET /api/v1/audit/logs`) is restricted to <code className="font-mono">auditor</code> and{" "}
          <code className="font-mono">admin</code> roles. Switch role in the top bar to test export.
        </div>
      )}

      <div className="cyber-card overflow-hidden rounded-2xl">
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-[#302344] bg-[#10101D] text-[11px] font-semibold uppercase tracking-wider text-[#C4A5FF]">
                <th className="px-4 py-3.5">Timestamp</th>
                <th className="px-4 py-3.5">Actor & Role</th>
                <th className="px-4 py-3.5">Action</th>
                <th className="px-4 py-3.5">Resource / Scope</th>
                <th className="px-4 py-3.5">Policy Gate</th>
                <th className="px-4 py-3.5 text-right">Policy Hash</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#302344]/65">
              {logs.map((log, idx) => (
                <tr key={`${log.timestamp}-${idx}`} className="transition-colors hover:bg-[#1C1830]/75">
                  <td className="px-4 py-3.5 font-mono text-[11px] text-[#A9A3BD] whitespace-nowrap">{log.timestamp}</td>
                  <td className="px-4 py-3.5">
                    <span className="font-mono text-[#F8F7FF]">{log.actor}</span>
                    <span className="ml-2 rounded border border-[#302344] bg-[#080810] px-1.5 py-0.5 font-mono text-[10px] text-[#C4A5FF]">
                      {log.role}
                    </span>
                  </td>
                  <td className="px-4 py-3.5">
                    <span
                      className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 font-mono text-[10px] font-semibold ${
                        log.action.includes("DENY")
                          ? "border-[#F43F5E]/45 bg-[#F43F5E]/15 text-[#FDA4AF]"
                          : "border-[#9B30FF]/45 bg-[#9B30FF]/15 text-[#C4A5FF]"
                      }`}
                    >
                      <ScrollText className="h-3 w-3" />
                      {log.action}
                    </span>
                  </td>
                  <td className="px-4 py-3.5 font-mono text-[#F8F7FF]">
                    {log.resource}
                    {log.violationCode && (
                      <p className="mt-0.5 text-[10px] text-[#FDA4AF]">{log.violationCode}</p>
                    )}
                  </td>
                  <td className="px-4 py-3.5">
                    <span className="inline-flex items-center gap-1 text-[#6EE7B7]">
                      <ShieldCheck className="h-3.5 w-3.5" />
                      {log.policyEnforced ? "Enforced" : "Bypass"}
                    </span>
                  </td>
                  <td className="px-4 py-3.5 text-right font-mono text-[11px] text-[#A9A3BD]">
                    {log.policyHashShort}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

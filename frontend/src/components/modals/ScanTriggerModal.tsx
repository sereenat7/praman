"use client";

import React, { useState } from "react";
import { Play, ShieldCheck, X } from "lucide-react";
import { usePraman } from "@/components/providers/PramanProvider";
import { triggerDiscoveryScan } from "@/lib/api";

export function ScanTriggerModal() {
  const { scanModalOpen, setScanModalOpen, role } = usePraman();
  const [target, setTarget] = useState<"au.bank.in" | "labbank.local">("au.bank.in");
  const [submitting, setSubmitting] = useState(false);
  const [resultMsg, setResultMsg] = useState<string | null>(null);

  if (!scanModalOpen) return null;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setResultMsg(null);
    const res = await triggerDiscoveryScan(target, role);
    setResultMsg(res.message);
    setSubmitting(false);
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-xs">
      <div className="w-full max-w-md rounded-2xl border border-[#302344] bg-[#151323] p-6 shadow-[0_0_40px_rgba(177,65,255,0.28)]">
        <div className="flex items-start justify-between">
          <div>
            <h2 className="text-base font-semibold text-[#F8F7FF]">Trigger Temporal Discovery Scan</h2>
            <p className="mt-1 text-xs text-[#A9A3BD]">
              Enforces <code className="font-mono text-[#C4A5FF]">TARGET_POLICY</code> prior to BBOT / adapter execution.
            </p>
          </div>
          <button
            type="button"
            onClick={() => setScanModalOpen(false)}
            className="rounded-lg border border-[#302344] bg-[#1C1830] p-1.5 text-[#A9A3BD] hover:border-[#B44CFF] hover:text-[#F8F7FF]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="mt-5 space-y-4">
          <div>
            <label className="block text-xs font-medium text-[#C4A5FF]">Authorized Target Scope</label>
            <select
              value={target}
              onChange={(e) => setTarget(e.target.value as "au.bank.in" | "labbank.local")}
              className="mt-1.5 w-full rounded-xl border border-[#302344] bg-[#080810] px-3.5 py-2.5 text-sm text-[#F8F7FF] focus:border-[#B44CFF] focus:outline-none"
            >
              <option value="au.bank.in">au.bank.in (100% Passive External Discovery)</option>
              <option value="labbank.local">labbank.local (Mode A Docker Simulation Bank)</option>
            </select>
          </div>

          <div className="flex items-start gap-2.5 rounded-xl border border-[#10B981]/35 bg-[#10B981]/10 p-3 text-xs text-[#A7F3D0]">
            <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-[#10B981]" />
            <span>
              {target === "au.bank.in"
                ? "PASSIVE_ONLY=true locked: Active flags, Nuclei, and HTTP crawl modules are rejected at worker policy gate."
                : "Lab simulation scope: Correlates Docker CMDB, WAF logs, SBOMs, and authorized lab validation."}
            </span>
          </div>

          {resultMsg && (
            <div className="rounded-xl border border-[#9B30FF]/45 bg-[#1C1830] p-3 text-xs text-[#F8F7FF]">
              {resultMsg}
            </div>
          )}

          <div className="flex items-center justify-end gap-2.5 pt-2">
            <button
              type="button"
              onClick={() => setScanModalOpen(false)}
              className="btn-cyber-secondary rounded-xl px-4 py-2 text-xs font-medium"
            >
              Close
            </button>
            <button
              type="submit"
              disabled={submitting || role === "auditor"}
              className="btn-cyber-primary inline-flex items-center gap-2 rounded-xl px-4 py-2 text-xs font-semibold"
            >
              <Play className="h-3.5 w-3.5" />
              {role === "auditor" ? "Auditor Read-Only" : submitting ? "Dispatching..." : "Start Workflow"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

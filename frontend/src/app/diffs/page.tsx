"use client";

import React, { useEffect, useState } from "react";
import { BellRing, FileDiff, Webhook } from "lucide-react";
import { usePraman } from "@/components/providers/PramanProvider";
import { getSnapshotDiffs } from "@/lib/api";
import { PREVIEW_DIFFS } from "@/lib/previewData";
import type { SnapshotDiffRecord } from "@/lib/types";

export default function SnapshotDiffsPage() {
  const { role } = usePraman();
  const [diffs, setDiffs] = useState<SnapshotDiffRecord[]>(PREVIEW_DIFFS);
  const [filterType, setFilterType] = useState<"ALL" | "ADDED" | "REMOVED" | "MODIFIED">("ALL");

  useEffect(() => {
    let active = true;
    void getSnapshotDiffs("RUN-2026-12-18-04", role).then((res) => {
      if (active) setDiffs(res.data);
    });
    return () => {
      active = false;
    };
  }, [role]);

  const visible = diffs.filter((d) => filterType === "ALL" || d.changeType === filterType);

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <span className="inline-flex items-center gap-1.5 rounded-full border border-[#9B30FF]/40 bg-[#151323] px-3 py-1 text-[11px] font-medium text-[#C4A5FF]">
            <FileDiff className="h-3.5 w-3.5 text-[#D946EF]" />
            Continuous Monitoring · T5.2
          </span>
          <h1 className="mt-2.5 text-2xl font-semibold tracking-tight text-[#F8F7FF]">
            Immutable Snapshot Diffs & SIEM Alerts
          </h1>
          <p className="mt-1 text-sm text-[#A9A3BD]">
            Structural changes computed between consecutive PostgreSQL snapshots and dispatched via webhooks.
          </p>
        </div>

        <div className="flex items-center gap-2">
          {(["ALL", "ADDED", "MODIFIED", "REMOVED"] as const).map((t) => (
            <button
              key={t}
              type="button"
              onClick={() => setFilterType(t)}
              className={`rounded-xl border px-3 py-1.5 text-xs font-medium transition ${
                filterType === t
                  ? "border-[#B44CFF] bg-[#9B30FF]/25 text-[#F8F7FF]"
                  : "border-[#302344] bg-[#151323] text-[#A9A3BD] hover:border-[#9B30FF]"
              }`}
            >
              {t}
            </button>
          ))}
        </div>
      </div>

      <div className="space-y-3">
        {visible.map((item, idx) => (
          <div
            key={`${item.entityName}-${idx}`}
            className="cyber-card cyber-card-interactive flex flex-col justify-between gap-4 rounded-2xl p-5 sm:flex-row sm:items-center"
          >
            <div className="space-y-1.5">
              <div className="flex flex-wrap items-center gap-2">
                <span
                  className={`rounded-md border px-2 py-0.5 font-mono text-[11px] font-semibold ${
                    item.changeType === "ADDED"
                      ? "border-[#D946EF]/45 bg-[#D946EF]/15 text-[#F5D0FE]"
                      : item.changeType === "REMOVED"
                        ? "border-[#F43F5E]/45 bg-[#F43F5E]/15 text-[#FDA4AF]"
                        : "border-[#9B30FF]/45 bg-[#9B30FF]/15 text-[#C4A5FF]"
                  }`}
                >
                  {item.changeType}
                </span>
                <span className="rounded border border-[#302344] bg-[#080810] px-2 py-0.5 text-[11px] text-[#A9A3BD]">
                  {item.entityType}
                </span>
                <span className="font-mono text-[11px] text-[#7B7494]">
                  {item.prevRunLabel} → {item.runLabel}
                </span>
              </div>
              <p className="font-mono text-sm font-semibold text-[#F8F7FF]">{item.entityName}</p>
              <p className="text-xs text-[#A9A3BD]">{item.detail}</p>
            </div>

            <div className="flex shrink-0 flex-col items-start gap-1.5 sm:items-end">
              <span className="inline-flex items-center gap-1.5 rounded-full border border-[#10B981]/35 bg-[#10B981]/10 px-2.5 py-1 text-[11px] font-medium text-[#6EE7B7]">
                <Webhook className="h-3.5 w-3.5" />
                {item.webhookStatus}
              </span>
              <span className="inline-flex items-center gap-1 font-mono text-[11px] text-[#7B7494]">
                <BellRing className="h-3 w-3 text-[#B44CFF]" />
                {item.createdAt}
              </span>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

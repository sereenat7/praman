"use client";

import React, { useEffect, useState } from "react";
import { usePraman } from "@/components/providers/PramanProvider";
import { InventoryTable, type InventoryColumn } from "@/components/tables/InventoryTable";
import { ConfidenceMeter } from "@/components/ui/Badges";
import { getInventory } from "@/lib/api";
import { PREVIEW_APIS } from "@/lib/previewData";
import type { ApiRecord } from "@/lib/types";

export default function ApisInventoryPage() {
  const { role, openEvidence } = usePraman();
  const [rows, setRows] = useState<ApiRecord[]>(PREVIEW_APIS);

  useEffect(() => {
    let active = true;
    void getInventory("apis", role).then((res) => {
      if (active) setRows(res.data);
    });
    return () => {
      active = false;
    };
  }, [role]);

  const columns: InventoryColumn<ApiRecord>[] = [
    {
      key: "basePath",
      header: "API Route & Name",
      render: (r) => (
        <div>
          <div className="flex items-center gap-2">
            <span className="font-mono font-semibold text-[#F8F7FF]">{r.basePath}</span>
            {r.isShadow && (
              <span className="rounded border border-[#F43F5E]/50 bg-[#F43F5E]/15 px-1.5 py-0.5 text-[10px] font-semibold text-[#FDA4AF]">
                SHADOW API
              </span>
            )}
          </div>
          <p className="mt-0.5 text-[11px] text-[#A9A3BD]">
            {r.name} · {r.assetFqdn}
          </p>
        </div>
      ),
      csvValue: (r) => `${r.basePath} (${r.assetFqdn})`,
    },
    {
      key: "protocol",
      header: "Protocol",
      render: (r) => (
        <span className="rounded-md border border-[#9B30FF]/45 bg-[#9B30FF]/15 px-2 py-0.5 font-mono text-[11px] font-semibold text-[#C4A5FF]">
          {r.protocol} {r.version ?? ""}
        </span>
      ),
      csvValue: (r) => `${r.protocol} ${r.version ?? ""}`.trim(),
    },
    {
      key: "auth",
      header: "Auth & Exposure",
      render: (r) => (
        <div>
          <p className={r.authType.includes("None") ? "font-medium text-[#FDA4AF]" : "text-[#F8F7FF]"}>{r.authType}</p>
          <p className="text-[11px] text-[#A9A3BD]">{r.exposure}</p>
        </div>
      ),
      csvValue: (r) => `${r.authType} (${r.exposure})`,
    },
    {
      key: "spec",
      header: "Spec Status",
      render: (r) => (
        <span className={r.isDocumented ? "text-[#6EE7B7]" : "text-[#FDBA74]"}>
          {r.isDocumented ? "Documented Spec" : "Undocumented Diff"}
        </span>
      ),
      csvValue: (r) => (r.isDocumented ? "Documented" : "Undocumented"),
    },
    {
      key: "confidence",
      header: "Confidence",
      render: (r) => <ConfidenceMeter value={r.evidence.confidence} />,
      csvValue: (r) => r.evidence.confidence.toFixed(2),
    },
  ];

  return (
    <InventoryTable
      title="API & Shadow API Inventory"
      subtitle="Unified REST, SOAP, and GraphQL inventory diffed against WAF/eBPF telemetry and Semgrep code routes (T2.2)."
      badge="Inventory 2 of 6 · T2.2 Spec Diff"
      rows={rows}
      columns={columns}
      searchText={(r) => `${r.name} ${r.basePath} ${r.assetFqdn} ${r.protocol} ${r.authType}`}
      exportFilename="praman-apis.csv"
      quickFilters={[
        { label: "Shadow APIs Only", predicate: (r) => r.isShadow },
        { label: "REST", predicate: (r) => r.protocol === "REST" },
        { label: "SOAP / GraphQL", predicate: (r) => r.protocol !== "REST" },
      ]}
      onInspect={(r) =>
        openEvidence({
          title: r.basePath,
          subtitle: `${r.protocol} · ${r.assetFqdn}`,
          categoryLabel: r.isShadow ? "Shadow API Finding" : "Documented API",
          evidence: r.evidence,
        })
      }
    />
  );
}

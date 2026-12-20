"use client";

import React, { useEffect, useState } from "react";
import { usePraman } from "@/components/providers/PramanProvider";
import { InventoryTable, type InventoryColumn } from "@/components/tables/InventoryTable";
import { ConfidenceMeter, EnvBadge, RiskScorePill } from "@/components/ui/Badges";
import { getInventory } from "@/lib/api";
import { PREVIEW_SHADOW_ASSETS } from "@/lib/previewData";
import type { ShadowAssetRecord } from "@/lib/types";

export default function ShadowAssetsInventoryPage() {
  const { role, openEvidence } = usePraman();
  const [rows, setRows] = useState<ShadowAssetRecord[]>(PREVIEW_SHADOW_ASSETS);

  useEffect(() => {
    let active = true;
    void getInventory("shadow", role).then((res) => {
      if (active) setRows(res.data);
    });
    return () => {
      active = false;
    };
  }, [role]);

  const columns: InventoryColumn<ShadowAssetRecord>[] = [
    {
      key: "fqdn",
      header: "Shadow Domain",
      render: (r) => (
        <div>
          <p className="font-mono font-semibold text-[#F8F7FF]">{r.fqdn}</p>
          <p className="mt-0.5 text-[11px] text-[#A9A3BD]">{r.discoveredVia}</p>
        </div>
      ),
      csvValue: (r) => r.fqdn,
    },
    {
      key: "signals",
      header: "Noisy-OR Attribution Signals (T1.3)",
      render: (r) => (
        <div className="flex flex-wrap gap-1">
          {r.attributionSignals.map((sig) => (
            <span
              key={sig}
              className="rounded border border-[#9B30FF]/40 bg-[#9B30FF]/15 px-2 py-0.5 text-[10px] text-[#C4A5FF]"
            >
              {sig}
            </span>
          ))}
        </div>
      ),
      csvValue: (r) => r.attributionSignals.join("; "),
    },
    {
      key: "env",
      header: "Inferred Env",
      render: (r) => <EnvBadge env={r.environment} />,
      csvValue: (r) => r.environment,
    },
    {
      key: "attrScore",
      header: "Attribution Conf",
      render: (r) => <ConfidenceMeter value={r.attributionScore} />,
      csvValue: (r) => r.attributionScore.toFixed(2),
    },
    {
      key: "risk",
      header: "Risk Score",
      align: "right",
      render: (r) => <RiskScorePill score={r.riskScore} />,
      csvValue: (r) => String(r.riskScore),
    },
  ];

  return (
    <InventoryTable
      title="Shadow Assets Inventory"
      subtitle="Uncatalogued portals and subdomains absent from CMDB, scored via passive Noisy-OR attribution (T1.3)."
      badge="Inventory 6 of 6 · T1.3 Shadow Attribution"
      rows={rows}
      columns={columns}
      searchText={(r) => `${r.fqdn} ${r.discoveredVia} ${r.attributionSignals.join(" ")}`}
      exportFilename="praman-shadow-assets.csv"
      quickFilters={[
        { label: "Confirmed Shadow", predicate: (r) => r.status === "Confirmed Shadow" },
        { label: "Needs CMDB Onboarding", predicate: (r) => r.status === "Needs CMDB Onboarding" },
      ]}
      onInspect={(r) =>
        openEvidence({
          title: r.fqdn,
          subtitle: `${r.status} · Attribution ${r.attributionScore.toFixed(2)}`,
          categoryLabel: "Shadow Attribution",
          evidence: r.evidence,
          fqdnForEnvFeedback: r.fqdn,
          currentEnv: r.environment,
        })
      }
    />
  );
}

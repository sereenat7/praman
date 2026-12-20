"use client";

import React, { useEffect, useState } from "react";
import { usePraman } from "@/components/providers/PramanProvider";
import { InventoryTable, type InventoryColumn } from "@/components/tables/InventoryTable";
import { ConfidenceMeter, EnvBadge, RiskScorePill } from "@/components/ui/Badges";
import { getInventory } from "@/lib/api";
import { PREVIEW_ASSETS } from "@/lib/previewData";
import type { AssetRecord } from "@/lib/types";

export default function AssetsInventoryPage() {
  const { role, openEvidence } = usePraman();
  const [rows, setRows] = useState<AssetRecord[]>(PREVIEW_ASSETS);

  useEffect(() => {
    let active = true;
    void getInventory("assets", role).then((res) => {
      if (active) setRows(res.data);
    });
    return () => {
      active = false;
    };
  }, [role]);

  const columns: InventoryColumn<AssetRecord>[] = [
    {
      key: "fqdn",
      header: "Asset FQDN",
      render: (r) => (
        <div>
          <div className="flex items-center gap-2">
            <span className="font-mono font-semibold text-[#F8F7FF]">{r.fqdn}</span>
            {r.isShadow && (
              <span className="rounded border border-[#D946EF]/50 bg-[#D946EF]/18 px-1.5 py-0.5 text-[10px] font-semibold text-[#F5D0FE]">
                SHADOW
              </span>
            )}
          </div>
          <p className="mt-0.5 text-[11px] text-[#A9A3BD]">{r.businessUnit}</p>
        </div>
      ),
      csvValue: (r) => r.fqdn,
    },
    {
      key: "ip",
      header: "IP / ASN",
      render: (r) => (
        <div>
          <p className="font-mono text-[#F8F7FF]">{r.ip ?? "—"}</p>
          <p className="font-mono text-[11px] text-[#A9A3BD]">{r.asn ?? "—"}</p>
        </div>
      ),
      csvValue: (r) => `${r.ip ?? ""} ${r.asn ?? ""}`.trim(),
    },
    {
      key: "env",
      header: "Environment (T2.1)",
      render: (r) => (
        <div>
          <EnvBadge env={r.environment} />
          <p className="mt-1 text-[10px] text-[#A9A3BD]">{r.envTier}</p>
        </div>
      ),
      csvValue: (r) => r.environment,
    },
    {
      key: "confidence",
      header: "Confidence",
      render: (r) => <ConfidenceMeter value={r.envConfidence} />,
      csvValue: (r) => r.envConfidence.toFixed(2),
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
      title="External & Internal Assets Inventory"
      subtitle="Passively discovered domains, hybrid AI environment classification, and CMDB ownership correlation."
      badge="Inventory 1 of 6 · T1.1 & T2.1"
      rows={rows}
      columns={columns}
      searchText={(r) => `${r.fqdn} ${r.ip ?? ""} ${r.environment} ${r.businessUnit} ${r.attributionSource ?? ""}`}
      exportFilename="praman-assets.csv"
      quickFilters={[
        { label: "Shadow Only", predicate: (r) => r.isShadow },
        { label: "Prod", predicate: (r) => r.environment === "Prod" },
        { label: "Unclassified (<0.75)", predicate: (r) => r.environment.startsWith("Unclassified") },
      ]}
      onInspect={(r) =>
        openEvidence({
          title: r.fqdn,
          subtitle: `${r.businessUnit} • ${r.environment}`,
          categoryLabel: "Asset Snapshot",
          evidence: r.evidence,
          fqdnForEnvFeedback: r.fqdn,
          currentEnv: r.environment,
        })
      }
    />
  );
}

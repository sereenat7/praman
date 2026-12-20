"use client";

import React, { useEffect, useState } from "react";
import { usePraman } from "@/components/providers/PramanProvider";
import { InventoryTable, type InventoryColumn } from "@/components/tables/InventoryTable";
import { ConfidenceMeter, SeverityBadge } from "@/components/ui/Badges";
import { getInventory } from "@/lib/api";
import { PREVIEW_THIRD_PARTIES } from "@/lib/previewData";
import type { ThirdPartyRecord } from "@/lib/types";

export default function ThirdPartiesInventoryPage() {
  const { role, openEvidence } = usePraman();
  const [rows, setRows] = useState<ThirdPartyRecord[]>(PREVIEW_THIRD_PARTIES);

  useEffect(() => {
    let active = true;
    void getInventory("third_parties", role).then((res) => {
      if (active) setRows(res.data);
    });
    return () => {
      active = false;
    };
  }, [role]);

  const columns: InventoryColumn<ThirdPartyRecord>[] = [
    {
      key: "vendor",
      header: "Third-Party / Supply-Chain Component",
      render: (r) => (
        <div>
          <p className="font-semibold text-[#F8F7FF]">{r.vendorName}</p>
          <p className="mt-0.5 text-[11px] text-[#C4A5FF]">{r.category}</p>
        </div>
      ),
      csvValue: (r) => `${r.vendorName} (${r.category})`,
    },
    {
      key: "assets",
      header: "Dependent Bank Assets",
      render: (r) => (
        <div className="flex flex-wrap gap-1">
          {r.dependentAssets.map((fqdn) => (
            <span
              key={fqdn}
              className="rounded border border-[#302344] bg-[#080810] px-2 py-0.5 font-mono text-[11px] text-[#A9A3BD]"
            >
              {fqdn}
            </span>
          ))}
        </div>
      ),
      csvValue: (r) => r.dependentAssets.join("; "),
    },
    {
      key: "blast",
      header: "Blast Radius",
      render: (r) => (
        <div className="font-mono tabular-nums">
          <p className="text-[#F8F7FF]">{r.blastRadiusAssets} assets</p>
          <p className="text-[11px] text-[#FDA4AF]">{r.linkedCves} linked CVEs</p>
        </div>
      ),
      csvValue: (r) => `${r.blastRadiusAssets} assets / ${r.linkedCves} CVEs`,
    },
    {
      key: "conc",
      header: "Concentration Risk",
      render: (r) => <SeverityBadge band={r.concentrationRisk} />,
      csvValue: (r) => r.concentrationRisk,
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
      title="Third-Party & Supply Chain Inventory"
      subtitle="External CDNs, payment switches, SaaS widgets, and OSS dependencies correlated across DOM, CSP, cloud, and SBOMs (T4.1)."
      badge="Inventory 5 of 6 · T4.1 Supply Chain"
      rows={rows}
      columns={columns}
      searchText={(r) => `${r.vendorName} ${r.category} ${r.dependentAssets.join(" ")}`}
      exportFilename="praman-third-parties.csv"
      quickFilters={[
        { label: "Critical Concentration", predicate: (r) => r.concentrationRisk === "CRITICAL" },
        { label: "Linked CVEs > 0", predicate: (r) => r.linkedCves > 0 },
      ]}
      onInspect={(r) =>
        openEvidence({
          title: r.vendorName,
          subtitle: `${r.category} · Blast radius ${r.blastRadiusAssets} assets`,
          categoryLabel: "Third-Party Dependency",
          evidence: r.evidence,
        })
      }
    />
  );
}

"use client";

import React, { useEffect, useState } from "react";
import { usePraman } from "@/components/providers/PramanProvider";
import { InventoryTable, type InventoryColumn } from "@/components/tables/InventoryTable";
import { ConfidenceMeter } from "@/components/ui/Badges";
import { getInventory } from "@/lib/api";
import { PREVIEW_INFRA } from "@/lib/previewData";
import type { InfraRecord } from "@/lib/types";

export default function InfraInventoryPage() {
  const { role, openEvidence } = usePraman();
  const [rows, setRows] = useState<InfraRecord[]>(PREVIEW_INFRA);

  useEffect(() => {
    let active = true;
    void getInventory("infra", role).then((res) => {
      if (active) setRows(res.data);
    });
    return () => {
      active = false;
    };
  }, [role]);

  const columns: InventoryColumn<InfraRecord>[] = [
    {
      key: "fqdn",
      header: "Host & Network",
      render: (r) => (
        <div>
          <p className="font-mono font-semibold text-[#F8F7FF]">{r.assetFqdn}</p>
          <p className="font-mono text-[11px] text-[#A9A3BD]">
            {r.ip} · {r.asn} · {r.cloudProvider}
          </p>
        </div>
      ),
      csvValue: (r) => `${r.assetFqdn} (${r.ip} / ${r.cloudProvider})`,
    },
    {
      key: "edge",
      header: "CDN / WAF Edge",
      render: (r) => (
        <div>
          <p className="text-[#F8F7FF]">{r.cdnProvider ?? "Direct Origin (No CDN)"}</p>
          <p className={r.wafProvider ? "text-[11px] text-[#6EE7B7]" : "text-[11px] text-[#FDBA74]"}>
            {r.wafProvider ?? "No WAF Detected"}
          </p>
        </div>
      ),
      csvValue: (r) => `${r.cdnProvider ?? "None"} / ${r.wafProvider ?? "None"}`,
    },
    {
      key: "dns",
      header: "DNS Security",
      render: (r) => (
        <div className="flex flex-wrap gap-1 font-mono text-[10px]">
          {(["spf", "dmarc", "bimi", "tlsRpt"] as const).map((flag) => (
            <span
              key={flag}
              className={`rounded border px-1.5 py-0.5 uppercase ${
                r.dnsSecurity[flag]
                  ? "border-[#10B981]/40 bg-[#10B981]/12 text-[#6EE7B7]"
                  : "border-[#302344] bg-[#080810] text-[#7B7494]"
              }`}
            >
              {flag}
            </span>
          ))}
        </div>
      ),
      csvValue: (r) =>
        `SPF:${r.dnsSecurity.spf} DMARC:${r.dnsSecurity.dmarc} BIMI:${r.dnsSecurity.bimi} TLS-RPT:${r.dnsSecurity.tlsRpt}`,
    },
    {
      key: "tech",
      header: "Detected Stack (T3.1)",
      render: (r) => (
        <div className="flex flex-wrap gap-1">
          {r.techStack.map((t) => (
            <span
              key={t}
              className="rounded border border-[#302344] bg-[#1C1830] px-1.5 py-0.5 text-[10px] text-[#C4A5FF]"
            >
              {t}
            </span>
          ))}
        </div>
      ),
      csvValue: (r) => r.techStack.join("; "),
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
      title="Infrastructure, Edge & Tech Stack Inventory"
      subtitle="Passive ASN, cloud, WAF/CDN, TLS metadata, DNS security (SPF/DMARC/BIMI/TLS-RPT), and tiered tech fingerprints."
      badge="Inventory 3 of 6 · T1.2 & T3.1"
      rows={rows}
      columns={columns}
      searchText={(r) => `${r.assetFqdn} ${r.cloudProvider} ${r.wafProvider ?? ""} ${r.techStack.join(" ")}`}
      exportFilename="praman-infrastructure.csv"
      quickFilters={[
        { label: "Unprotected Origin (No WAF)", predicate: (r) => !r.wafProvider },
        { label: "Full DMARC+BIMI", predicate: (r) => r.dnsSecurity.dmarc && r.dnsSecurity.bimi },
      ]}
      onInspect={(r) =>
        openEvidence({
          title: r.assetFqdn,
          subtitle: r.tlsSummary,
          categoryLabel: "Infrastructure Profile",
          evidence: r.evidence,
        })
      }
    />
  );
}

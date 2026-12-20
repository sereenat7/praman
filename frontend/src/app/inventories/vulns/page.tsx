"use client";

import React, { useEffect, useState } from "react";
import { usePraman } from "@/components/providers/PramanProvider";
import { InventoryTable, type InventoryColumn } from "@/components/tables/InventoryTable";
import { RiskScorePill } from "@/components/ui/Badges";
import { getInventory } from "@/lib/api";
import { PREVIEW_VULNS } from "@/lib/previewData";
import type { VulnerabilityRecord } from "@/lib/types";

export default function VulnerabilitiesInventoryPage() {
  const { role, openEvidence } = usePraman();
  const [rows, setRows] = useState<VulnerabilityRecord[]>(PREVIEW_VULNS);

  useEffect(() => {
    let active = true;
    void getInventory("vulns", role).then((res) => {
      if (active) setRows(res.data);
    });
    return () => {
      active = false;
    };
  }, [role]);

  const columns: InventoryColumn<VulnerabilityRecord>[] = [
    {
      key: "cve",
      header: "CVE & Component",
      render: (r) => (
        <div>
          <div className="flex items-center gap-2">
            <span className="font-mono font-semibold text-[#F8F7FF]">{r.cveId}</span>
            {r.inKev && (
              <span className="rounded border border-[#F43F5E]/55 bg-[#F43F5E]/20 px-1.5 py-0.5 text-[10px] font-semibold text-[#FDA4AF]">
                CISA/ENISA KEV
              </span>
            )}
          </div>
          <p className="mt-0.5 font-mono text-[11px] text-[#A9A3BD]">
            {r.product}@{r.version} · {r.assetFqdn}
          </p>
        </div>
      ),
      csvValue: (r) => `${r.cveId} (${r.product}@${r.version})`,
    },
    {
      key: "cvss_epss",
      header: "CVSS / EPSS",
      render: (r) => (
        <div className="font-mono tabular-nums">
          <p className="text-[#F8F7FF]">CVSS {r.cvss.toFixed(1)}</p>
          <p className="text-[11px] text-[#C4A5FF]">EPSS {(r.epss * 100).toFixed(1)}%</p>
        </div>
      ),
      csvValue: (r) => `CVSS ${r.cvss.toFixed(1)} / EPSS ${(r.epss * 100).toFixed(1)}%`,
    },
    {
      key: "verdict",
      header: "LLM Judge & VEX (T3.3)",
      render: (r) => (
        <div>
          <span
            className={`inline-block rounded-md border px-2 py-0.5 text-[11px] font-medium ${
              r.aiVerdict === "Applicable"
                ? "border-[#F43F5E]/45 bg-[#F43F5E]/15 text-[#FDA4AF]"
                : r.aiVerdict === "Mitigated by WAF/Gate"
                  ? "border-[#10B981]/40 bg-[#10B981]/12 text-[#6EE7B7]"
                  : "border-[#9B30FF]/45 bg-[#9B30FF]/15 text-[#C4A5FF]"
            }`}
          >
            {r.aiVerdict}
          </span>
          <p className="mt-1 font-mono text-[10px] text-[#A9A3BD]">VEX: {r.vexStatus}</p>
        </div>
      ),
      csvValue: (r) => `${r.aiVerdict} (VEX: ${r.vexStatus})`,
    },
    {
      key: "ssvc",
      header: "SSVC Action",
      render: (r) => <span className="text-xs font-medium text-[#F8F7FF]">{r.ssvcCategory}</span>,
      csvValue: (r) => r.ssvcCategory,
    },
    {
      key: "risk",
      header: "Composite Risk",
      align: "right",
      render: (r) => <RiskScorePill score={r.riskScore} />,
      csvValue: (r) => String(r.riskScore),
    },
  ];

  return (
    <InventoryTable
      title="Vulnerability & AI Applicability Inventory"
      subtitle="Dependency-Track v5.1+ enrichment (CVSS, EPSS, CISA/ENISA KEV, VEX) with Private-VPC LLM applicability triage."
      badge="Inventory 4 of 6 · T3.2 & T3.3"
      rows={rows}
      columns={columns}
      searchText={(r) => `${r.cveId} ${r.product} ${r.assetFqdn} ${r.aiVerdict} ${r.ssvcCategory}`}
      exportFilename="praman-vulnerabilities.csv"
      quickFilters={[
        { label: "KEV Only", predicate: (r) => r.inKev },
        { label: "Applicable", predicate: (r) => r.aiVerdict === "Applicable" },
        { label: "Needs Review", predicate: (r) => r.aiVerdict === "Needs Human Review" },
      ]}
      onInspect={(r) =>
        openEvidence({
          title: r.cveId,
          subtitle: `${r.product}@${r.version} on ${r.assetFqdn}`,
          categoryLabel: "CVE Triage Verdict",
          evidence: r.evidence,
        })
      }
    />
  );
}

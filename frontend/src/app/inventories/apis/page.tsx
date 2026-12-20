"use client";

import { InventoryPage, Mono, txt } from "@/components/tables/InventoryPage";
import { ConfidenceMeter } from "@/components/ui/Badges";
import type { EvidenceItem } from "@/lib/types";

interface ApiRow extends Record<string, unknown> {
  name: string;
  asset: string;
  protocol: string;
  base_path: string;
  version: string | null;
  auth_type: string | null;
  exposure: string | null;
  is_documented: boolean;
  is_shadow: boolean;
  confidence: string | null;
  evidence: EvidenceItem[];
}

export default function ApisPage() {
  return (
    <InventoryPage<ApiRow>
      type="apis"
      title="APIs & Shadow"
      subtitle="Documented and undocumented (shadow) APIs with authentication and exposure"
      badge="Inventory 2 of 6"
      exportFilename="apis.csv"
      searchText={(r) => `${r.name} ${r.asset} ${r.base_path} ${r.protocol}`}
      quickFilters={[
        { label: "Shadow APIs", predicate: (r) => r.is_shadow },
        { label: "Documented", predicate: (r) => r.is_documented },
      ]}
      columns={[
        {
          key: "api",
          header: "API",
          render: (r) => (
            <div>
              <p className="text-[#F8F7FF]">{r.name}</p>
              <Mono>{r.base_path}</Mono>
            </div>
          ),
          csvValue: (r) => `${r.name} ${r.base_path}`,
        },
        { key: "asset", header: "Asset", render: (r) => <Mono>{r.asset}</Mono>, csvValue: (r) => r.asset },
        { key: "proto", header: "Protocol", render: (r) => r.protocol, csvValue: (r) => r.protocol },
        { key: "auth", header: "Auth", render: (r) => txt(r.auth_type), csvValue: (r) => txt(r.auth_type) },
        {
          key: "state",
          header: "Status",
          render: (r) =>
            r.is_shadow ? (
              <span className="rounded-full border border-[#F43F5E]/45 bg-[#F43F5E]/15 px-2.5 py-0.5 text-xs text-[#FDA4AF]">▲ Shadow API</span>
            ) : (
              <span className="text-xs text-[#6EE7B7]">Documented</span>
            ),
          csvValue: (r) => (r.is_shadow ? "Shadow" : "Documented"),
        },
        { key: "conf", header: "Confidence", render: (r) => <ConfidenceMeter value={r.confidence} />, csvValue: (r) => txt(r.confidence) },
      ]}
      toEvidence={(r) => ({
        title: `${r.protocol} ${r.base_path}`,
        subtitle: r.asset,
        categoryLabel: r.is_shadow ? "Shadow API" : "API",
        confidence: r.confidence,
        evidence: r.evidence,
        facts: [["Version", txt(r.version)], ["Authentication", txt(r.auth_type)], ["Exposure", txt(r.exposure)]],
      })}
    />
  );
}

"use client";

import { InventoryPage, Mono, txt } from "@/components/tables/InventoryPage";
import { ConfidenceMeter } from "@/components/ui/Badges";
import type { EvidenceItem } from "@/lib/types";

interface ShadowRow extends Record<string, unknown> {
  name: string;
  type: "asset" | "api";
  asset?: string;
  exposure?: string | null;
  auth_type?: string | null;
  confidence: string | null;
  evidence: EvidenceItem[];
}

export default function ShadowPage() {
  return (
    <InventoryPage<ShadowRow>
      type="shadow"
      title="Shadow Assets"
      subtitle="Assets and APIs seen in traffic but missing from the register"
      badge="Inventory 6 of 6"
      exportFilename="shadow.csv"
      searchText={(r) => `${r.name} ${r.asset ?? ""} ${r.type}`}
      columns={[
        { key: "name", header: "Name", render: (r) => <Mono>{r.name}</Mono>, csvValue: (r) => r.name },
        { key: "type", header: "Type", render: (r) => <span className="uppercase text-[11px] text-[#C4A5FF]">{r.type}</span>, csvValue: (r) => r.type },
        { key: "asset", header: "Asset", render: (r) => <Mono>{r.asset ?? r.name}</Mono>, csvValue: (r) => r.asset ?? r.name },
        { key: "exposure", header: "Exposure / auth", render: (r) => txt(r.exposure ?? r.auth_type), csvValue: (r) => txt(r.exposure ?? r.auth_type) },
        { key: "conf", header: "Confidence", render: (r) => <ConfidenceMeter value={r.confidence} />, csvValue: (r) => txt(r.confidence) },
      ]}
      toEvidence={(r) => ({
        title: r.name,
        subtitle: r.asset ?? "shadow asset",
        categoryLabel: r.type === "api" ? "Shadow API" : "Shadow asset",
        confidence: r.confidence,
        evidence: r.evidence,
      })}
    />
  );
}

"use client";

import { InventoryPage, txt } from "@/components/tables/InventoryPage";
import { ConfidenceMeter } from "@/components/ui/Badges";
import type { EvidenceItem } from "@/lib/types";

interface VendorRow extends Record<string, unknown> {
  name: string;
  criticality: "critical" | "high" | "medium" | "low";
  aliases: string[];
  advisories: number;
  confidence: string | null;
  evidence?: EvidenceItem[];
}

const COLOR = { critical: "#F43F5E", high: "#FB923C", medium: "#FACC15", low: "#38BDF8" } as const;

export default function ThirdPartiesPage() {
  return (
    <InventoryPage<VendorRow>
      type="third_parties"
      title="Third Parties"
      subtitle="Vendors from the bank's third-party register, with business criticality and advisories"
      badge="Inventory 5 of 6"
      exportFilename="third-parties.csv"
      searchText={(r) => `${r.name} ${r.aliases.join(" ")} ${r.criticality}`}
      quickFilters={[{ label: "Critical", predicate: (r) => r.criticality === "critical" }, { label: "Has advisories", predicate: (r) => r.advisories > 0 }]}
      columns={[
        { key: "name", header: "Vendor", render: (r) => <span className="text-[#F8F7FF]">{r.name}</span>, csvValue: (r) => r.name },
        {
          key: "crit",
          header: "Criticality tier",
          render: (r) => (
            <span className="rounded-full px-2.5 py-0.5 text-xs capitalize" style={{ color: COLOR[r.criticality], border: `1px solid ${COLOR[r.criticality]}66`, background: `${COLOR[r.criticality]}1f` }}>
              {r.criticality}
            </span>
          ),
          csvValue: (r) => r.criticality,
        },
        { key: "adv", header: "Advisories", align: "right", render: (r) => <span className="font-mono tabular-nums">{r.advisories}</span>, csvValue: (r) => String(r.advisories) },
        { key: "alias", header: "Also known as", render: (r) => txt(r.aliases), csvValue: (r) => txt(r.aliases) },
        { key: "conf", header: "Confidence", render: (r) => <ConfidenceMeter value={r.confidence} />, csvValue: (r) => txt(r.confidence) },
      ]}
      toEvidence={(r) => ({
        title: r.name,
        subtitle: `${r.criticality} criticality · ${r.advisories} advisories`,
        categoryLabel: "Third party",
        confidence: r.confidence,
        evidence: r.evidence ?? [],
        facts: [["Criticality tier", r.criticality], ["Aliases", txt(r.aliases)], ["Advisories", String(r.advisories)]],
      })}
    />
  );
}

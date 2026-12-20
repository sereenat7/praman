"use client";

import { InventoryPage, Mono, txt } from "@/components/tables/InventoryPage";
import { ConfidenceMeter, EnvBadge, SsvcBadge } from "@/components/ui/Badges";
import type { EvidenceItem, Tier } from "@/lib/types";

interface AssetRow extends Record<string, unknown> {
  name: string;
  environment: string | null;
  internet_facing: boolean;
  confidence: string | null;
  is_shadow: boolean;
  top_tier: Tier | null;
  top_risk: number | null;
  evidence: EvidenceItem[];
}

export default function AssetsPage() {
  return (
    <InventoryPage<AssetRow>
      type="assets"
      title="Assets"
      subtitle="Every host with its environment, exposure and worst open SSVC tier"
      badge="Inventory 1 of 6"
      exportFilename="assets.csv"
      searchText={(r) => `${r.name} ${r.environment}`}
      quickFilters={[
        { label: "Prod", predicate: (r) => r.environment === "Prod" },
        { label: "Internet-facing", predicate: (r) => r.internet_facing },
        { label: "Shadow", predicate: (r) => r.is_shadow },
      ]}
      columns={[
        { key: "name", header: "Asset", render: (r) => <Mono>{r.name}</Mono>, csvValue: (r) => r.name },
        { key: "env", header: "Environment", render: (r) => <EnvBadge env={r.environment ?? "Unclassified (Low Confidence)"} />, csvValue: (r) => txt(r.environment) },
        { key: "facing", header: "Internet-facing", render: (r) => (r.internet_facing ? "Yes" : "No"), csvValue: (r) => (r.internet_facing ? "Yes" : "No") },
        { key: "conf", header: "Confidence", render: (r) => <ConfidenceMeter value={r.confidence} />, csvValue: (r) => txt(r.confidence) },
        { key: "tier", header: "Worst open tier", render: (r) => (r.top_tier ? <SsvcBadge tier={r.top_tier} status="Open" /> : "—"), csvValue: (r) => txt(r.top_tier) },
        { key: "risk", header: "Top risk", align: "right", render: (r) => <span className="font-mono tabular-nums">{txt(r.top_risk)}</span>, csvValue: (r) => txt(r.top_risk) },
      ]}
      toEvidence={(r) => ({
        title: r.name,
        subtitle: `${txt(r.environment)} · ${r.internet_facing ? "internet-facing" : "internal"}`,
        categoryLabel: "Asset",
        confidence: r.confidence,
        evidence: r.evidence,
        fqdnForEnvFeedback: r.name,
        currentEnv: txt(r.environment),
      })}
    />
  );
}

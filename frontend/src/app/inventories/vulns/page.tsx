"use client";

import { InventoryPage, txt } from "@/components/tables/InventoryPage";
import {
  AiDiscountChip,
  BackportBadge,
  ConfidenceMeter,
  KevBadge,
  LicenseBadge,
  MaliciousBadge,
  RiskBadge,
  SsvcBadge,
} from "@/components/ui/Badges";
import type { VulnRow } from "@/lib/types";

type Row = VulnRow & Record<string, unknown>;

export default function VulnerabilitiesPage() {
  return (
    <InventoryPage<Row>
      type="vulns"
      title="Vulnerabilities"
      subtitle="Deduplicated findings ordered by SSVC tier, then Expected Risk"
      badge="Inventory 4 of 6"
      exportFilename="findings.csv"
      searchText={(r) => `${r.identifier} ${r.asset} ${r.component ?? ""} ${r.kind} ${r.tier ?? ""}`}
      quickFilters={[
        { label: "Act", predicate: (r) => r.tier === "Act" && r.status === "Open" },
        { label: "Act + Attend", predicate: (r) => (r.tier === "Act" || r.tier === "Attend") && r.status === "Open" },
        { label: "KEV", predicate: (r) => r.in_kev },
        { label: "Malicious / heuristic", predicate: (r) => r.badges.malicious !== null },
        { label: "Closed by VEX", predicate: (r) => r.status === "Suppressed" || r.status === "Resolved" },
      ]}
      columns={[
        {
          key: "finding",
          header: "Finding",
          render: (r) => (
            <div>
              <p className="font-mono font-semibold text-[#F8F7FF]">{r.identifier}</p>
              <p className="font-mono text-[11px] text-[#A9A3BD]">{r.asset}</p>
            </div>
          ),
          csvValue: (r) => `${r.identifier} ${r.asset}`,
        },
        { key: "kind", header: "Kind", render: (r) => <span className="text-[11px] text-[#C4A5FF]">{r.kind.replaceAll("_", " ")}</span>, csvValue: (r) => r.kind },
        { key: "tier", header: "SSVC tier", render: (r) => <SsvcBadge tier={r.tier} status={r.status} />, csvValue: (r) => txt(r.tier ?? r.status) },
        {
          key: "risk",
          header: "Expected Risk",
          render: (r) => (
            <span className="flex flex-wrap items-center gap-1.5">
              <RiskBadge shown={r.shown_risk} raw={r.raw_risk} zeroReason={r.shown_risk === 0 ? (r.status === "Open" ? "no Prod reach" : r.status) : null} />
              {r.ai_discounted && <AiDiscountChip withoutAi="see detail" />}
            </span>
          ),
          csvValue: (r) => `${txt(r.shown_risk)} (raw ${txt(r.raw_risk)})`,
        },
        {
          key: "badges",
          header: "Badges",
          render: (r) => (
            <span className="flex flex-wrap gap-1">
              {r.in_kev && <KevBadge />}
              {r.badges.malicious && <MaliciousBadge {...r.badges.malicious} />}
              {r.badges.license && <LicenseBadge {...r.badges.license} />}
              {r.badges.backport_suspected && <BackportBadge />}
            </span>
          ),
          csvValue: (r) => [r.in_kev && "KEV", r.badges.malicious?.label, r.badges.license?.spdx].filter(Boolean).join("; "),
        },
        { key: "epss", header: "EPSS", align: "right", render: (r) => <span className="font-mono tabular-nums">{txt(r.epss)}</span>, csvValue: (r) => txt(r.epss) },
        { key: "conf", header: "Confidence", render: (r) => <ConfidenceMeter value={r.confidence} />, csvValue: (r) => txt(r.confidence) },
      ]}
      toEvidence={(r) => ({
        title: r.finding_ref,
        subtitle: `${r.identifier} · ${r.asset}`,
        categoryLabel: "Finding",
        findingRef: r.finding_ref,
      })}
    />
  );
}

"use client";

import { InventoryPage, Mono, txt } from "@/components/tables/InventoryPage";
import { ConfidenceMeter } from "@/components/ui/Badges";
import type { EvidenceItem } from "@/lib/types";

interface InfraRow extends Record<string, unknown> {
  name: string;
  ips: string[];
  asn: string | null;
  cnames: string[];
  certificates: number;
  technologies: number;
  confidence: string | null;
  evidence: EvidenceItem[];
}

export default function InfraPage() {
  return (
    <InventoryPage<InfraRow>
      type="infra"
      title="Infrastructure"
      subtitle="IP addresses, ASNs, certificates and detected technologies"
      badge="Inventory 3 of 6"
      exportFilename="infrastructure.csv"
      searchText={(r) => `${r.name} ${r.ips.join(" ")} ${txt(r.asn)}`}
      columns={[
        { key: "host", header: "Host", render: (r) => <Mono>{r.name}</Mono>, csvValue: (r) => r.name },
        { key: "ips", header: "IP addresses", render: (r) => <Mono>{txt(r.ips)}</Mono>, csvValue: (r) => txt(r.ips) },
        { key: "asn", header: "ASN", render: (r) => txt(r.asn), csvValue: (r) => txt(r.asn) },
        { key: "certs", header: "Certificates", align: "right", render: (r) => <span className="font-mono tabular-nums">{r.certificates}</span>, csvValue: (r) => String(r.certificates) },
        { key: "tech", header: "Technologies", align: "right", render: (r) => <span className="font-mono tabular-nums">{r.technologies}</span>, csvValue: (r) => String(r.technologies) },
        { key: "conf", header: "Confidence", render: (r) => <ConfidenceMeter value={r.confidence} />, csvValue: (r) => txt(r.confidence) },
      ]}
      toEvidence={(r) => ({
        title: r.name,
        subtitle: `${txt(r.ips)} · ${txt(r.asn)}`,
        categoryLabel: "Infrastructure",
        confidence: r.confidence,
        evidence: r.evidence,
        facts: [["CNAMEs", txt(r.cnames)], ["Certificates", String(r.certificates)], ["Technologies detected", String(r.technologies)]],
      })}
    />
  );
}

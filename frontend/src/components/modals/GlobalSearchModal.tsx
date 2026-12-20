"use client";

import React, { useMemo, useState } from "react";
import { useRouter } from "next/navigation";
import { ArrowRight, Search, X } from "lucide-react";
import { usePraman } from "@/components/providers/PramanProvider";
import {
  PREVIEW_APIS,
  PREVIEW_ASSETS,
  PREVIEW_THIRD_PARTIES,
  PREVIEW_VULNS,
} from "@/lib/previewData";

export function GlobalSearchModal() {
  const { searchModalOpen, setSearchModalOpen, openEvidence } = usePraman();
  const [query, setQuery] = useState("");
  const router = useRouter();

  const results = useMemo(() => {
    const q = query.trim().toLowerCase();
    const items = [
      ...PREVIEW_ASSETS.map((a) => ({
        kind: "Asset",
        label: a.fqdn,
        sub: `${a.environment} • Risk ${a.riskScore}`,
        href: "/inventories/assets",
        evidence: a.evidence,
      })),
      ...PREVIEW_APIS.map((api) => ({
        kind: api.isShadow ? "Shadow API" : "API",
        label: api.basePath,
        sub: `${api.protocol} • ${api.assetFqdn}`,
        href: "/inventories/apis",
        evidence: api.evidence,
      })),
      ...PREVIEW_VULNS.map((v) => ({
        kind: v.inKev ? "KEV CVE" : "CVE",
        label: v.cveId,
        sub: `${v.product} ${v.version} on ${v.assetFqdn}`,
        href: "/inventories/vulns",
        evidence: v.evidence,
      })),
      ...PREVIEW_THIRD_PARTIES.map((tp) => ({
        kind: "Third Party",
        label: tp.vendorName,
        sub: `${tp.category} • ${tp.blastRadiusAssets} assets`,
        href: "/inventories/third-parties",
        evidence: tp.evidence,
      })),
    ];

    if (!q) return items.slice(0, 7);
    return items
      .filter((item) => item.label.toLowerCase().includes(q) || item.sub.toLowerCase().includes(q) || item.kind.toLowerCase().includes(q))
      .slice(0, 10);
  }, [query]);

  if (!searchModalOpen) return null;

  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center bg-black/70 px-4 pt-20 backdrop-blur-xs">
      <div className="w-full max-w-xl overflow-hidden rounded-2xl border border-[#302344] bg-[#151323] shadow-[0_0_48px_rgba(177,65,255,0.3)]">
        <div className="flex items-center gap-3 border-b border-[#302344] bg-[#10101D] px-4 py-3">
          <Search className="h-4 w-4 text-[#B44CFF]" />
          <input
            type="text"
            autoFocus
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search au.bank.in assets, CVEs, shadow APIs, third parties..."
            className="flex-1 bg-transparent text-sm text-[#F8F7FF] placeholder-[#7B7494] focus:outline-none"
          />
          <button
            type="button"
            onClick={() => setSearchModalOpen(false)}
            className="rounded-md border border-[#302344] px-1.5 py-0.5 text-[11px] text-[#A9A3BD] hover:border-[#B44CFF]"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>

        <div className="max-h-96 divide-y divide-[#302344]/60 overflow-y-auto">
          {results.length === 0 ? (
            <div className="p-6 text-center text-xs text-[#A9A3BD]">No matching findings found.</div>
          ) : (
            results.map((item, idx) => (
              <div
                key={`${item.kind}-${item.label}-${idx}`}
                className="flex items-center justify-between gap-3 px-4 py-3 transition hover:bg-[#1C1830]"
              >
                <button
                  type="button"
                  onClick={() => {
                    setSearchModalOpen(false);
                    router.push(item.href);
                  }}
                  className="flex min-w-0 flex-1 items-center gap-3 text-left"
                >
                  <span className="shrink-0 rounded-md border border-[#9B30FF]/40 bg-[#9B30FF]/15 px-2 py-0.5 text-[11px] font-medium text-[#C4A5FF]">
                    {item.kind}
                  </span>
                  <div className="min-w-0">
                    <p className="truncate font-mono text-xs font-medium text-[#F8F7FF]">{item.label}</p>
                    <p className="truncate text-[11px] text-[#A9A3BD]">{item.sub}</p>
                  </div>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setSearchModalOpen(false);
                    openEvidence({
                      title: item.label,
                      subtitle: item.sub,
                      categoryLabel: item.kind,
                      evidence: item.evidence,
                    });
                  }}
                  className="inline-flex shrink-0 items-center gap-1 rounded-lg border border-[#302344] bg-[#080810] px-2.5 py-1 text-[11px] text-[#C4A5FF] hover:border-[#B44CFF]"
                >
                  Evidence
                  <ArrowRight className="h-3 w-3" />
                </button>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}

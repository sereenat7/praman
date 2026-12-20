"use client";

import React, { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { ArrowRight, Search, X } from "lucide-react";
import { usePraman } from "@/components/providers/PramanProvider";
import { api } from "@/lib/api";
import type { InventoryType, Page } from "@/lib/types";

interface Hit {
  label: string;
  detail: string;
  href: string;
}

const SOURCES: { type: InventoryType; href: string; kind: string; name: (r: Record<string, unknown>) => string; detail: (r: Record<string, unknown>) => string }[] = [
  { type: "assets", href: "/inventories/assets", kind: "Asset", name: (r) => String(r.name), detail: (r) => String(r.environment ?? "") },
  { type: "apis", href: "/inventories/apis", kind: "API", name: (r) => String(r.name), detail: (r) => String(r.base_path ?? "") },
  { type: "vulns", href: "/inventories/vulns", kind: "Finding", name: (r) => String(r.identifier), detail: (r) => String(r.asset ?? "") },
  { type: "third_parties", href: "/inventories/third-parties", kind: "Vendor", name: (r) => String(r.name), detail: (r) => String(r.criticality ?? "") },
];

/** Searches the live inventories; nothing is matched against sample data. */
export function GlobalSearchModal() {
  const { searchModalOpen, setSearchModalOpen } = usePraman();
  const router = useRouter();
  const [query, setQuery] = useState("");
  const [hits, setHits] = useState<Hit[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const q = query.trim();
    if (!searchModalOpen || q.length < 2) return;
    let alive = true;
    const timer = setTimeout(() => {
      Promise.all(
        SOURCES.map((s) =>
          api<Page<Record<string, unknown>>>(`/inventories/${s.type}?q=${encodeURIComponent(q)}&limit=5`).then((page) =>
            page.rows.map((r) => ({ label: `${s.kind}: ${s.name(r)}`, detail: s.detail(r), href: s.href })),
          ),
        ),
      )
        .then((groups) => {
          if (!alive) return;
          setHits(groups.flat());
          setError(null);
        })
        .catch((e: unknown) => alive && setError(e instanceof Error ? e.message : "Search failed"));
    }, 200);
    return () => {
      alive = false;
      clearTimeout(timer);
    };
  }, [query, searchModalOpen]);

  if (!searchModalOpen) return null;
  const shown = query.trim().length < 2 ? [] : hits;

  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center bg-black/70 p-4 pt-[14vh] backdrop-blur-xs">
      <div className="w-full max-w-xl rounded-2xl border border-[#302344] bg-[#151323] shadow-[0_0_40px_rgba(177,65,255,0.28)]">
        <div className="flex items-center gap-2 border-b border-[#302344] px-4 py-3">
          <Search className="h-4 w-4 text-[#B44CFF]" />
          <input autoFocus value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search assets, APIs, findings, vendors…" aria-label="Global search" className="flex-1 bg-transparent text-sm text-[#F8F7FF] placeholder-[#7B7494] focus:outline-none" />
          <button type="button" onClick={() => setSearchModalOpen(false)} aria-label="Close search" className="rounded-lg border border-[#302344] p-1 text-[#A9A3BD] hover:text-white"><X className="h-4 w-4" /></button>
        </div>
        <ul className="max-h-80 overflow-y-auto p-2">
          {error && <li className="px-3 py-4 text-sm text-[#FDA4AF]">{error}</li>}
          {!error && query.trim().length >= 2 && shown.length === 0 && <li className="px-3 py-4 text-sm text-[#A9A3BD]">No matches.</li>}
          {shown.map((h, i) => (
            <li key={`${h.label}-${i}`}>
              <button type="button" onClick={() => { setSearchModalOpen(false); router.push(h.href); }} className="flex w-full items-center justify-between gap-3 rounded-xl px-3 py-2.5 text-left hover:bg-[#1C1830]">
                <span className="min-w-0"><span className="block truncate font-mono text-xs text-[#F8F7FF]">{h.label}</span><span className="block truncate text-[11px] text-[#A9A3BD]">{h.detail}</span></span>
                <ArrowRight className="h-3.5 w-3.5 shrink-0 text-[#B44CFF]" />
              </button>
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}

"use client";

import React from "react";
import { InventoryTable, type InventoryColumn } from "@/components/tables/InventoryTable";
import { usePraman, type EvidenceSelection } from "@/components/providers/PramanProvider";
import { DataState } from "@/components/ui/DataState";
import type { InventoryType, Page } from "@/lib/types";
import { useApi } from "@/lib/useApi";

type Row = Record<string, unknown>;

export function txt(value: unknown): string {
  if (value === null || value === undefined || value === "") return "—";
  return Array.isArray(value) ? value.join(", ") : String(value);
}

export function Mono({ children }: { children: React.ReactNode }) {
  return <span className="font-mono text-xs text-[#F8F7FF]">{children}</span>;
}

/** One inventory: fetch every row once, then filter, search, export and inspect in the browser. */
export function InventoryPage<T extends Row>({
  type,
  title,
  subtitle,
  badge,
  columns,
  searchText,
  exportFilename,
  toEvidence,
  quickFilters,
}: {
  type: InventoryType;
  title: string;
  subtitle: string;
  badge: string;
  columns: InventoryColumn<T>[];
  searchText: (row: T) => string;
  exportFilename: string;
  toEvidence: (row: T) => EvidenceSelection;
  quickFilters?: { label: string; predicate: (row: T) => boolean }[];
}) {
  const { openEvidence } = usePraman();
  const state = useApi<Page<T>>(`/inventories/${type}?limit=500`);
  return (
    <DataState state={state}>
      {(page) => (
        <InventoryTable
          title={title}
          subtitle={subtitle}
          badge={`${badge} · ${page.total} live rows`}
          rows={page.rows}
          columns={columns}
          searchText={searchText}
          exportFilename={exportFilename}
          onInspect={(row) => openEvidence(toEvidence(row))}
          quickFilters={quickFilters}
        />
      )}
    </DataState>
  );
}

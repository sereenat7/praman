"use client";

import React, { useMemo, useState } from "react";
import { Download, Eye, Search } from "lucide-react";

export interface InventoryColumn<T> {
  key: string;
  header: string;
  align?: "left" | "right";
  render: (row: T) => React.ReactNode;
  csvValue: (row: T) => string;
}

interface InventoryTableProps<T> {
  title: string;
  subtitle: string;
  badge: string;
  rows: T[];
  columns: InventoryColumn<T>[];
  searchText: (row: T) => string;
  exportFilename: string;
  onInspect: (row: T) => void;
  quickFilters?: {
    label: string;
    predicate: (row: T) => boolean;
  }[];
}

export function InventoryTable<T>({
  title,
  subtitle,
  badge,
  rows,
  columns,
  searchText,
  exportFilename,
  onInspect,
  quickFilters = [],
}: InventoryTableProps<T>) {
  const [query, setQuery] = useState("");
  const [activeFilterIdx, setActiveFilterIdx] = useState<number>(-1);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return rows.filter((row) => {
      if (activeFilterIdx >= 0 && quickFilters[activeFilterIdx]) {
        if (!quickFilters[activeFilterIdx].predicate(row)) return false;
      }
      if (!q) return true;
      return searchText(row).toLowerCase().includes(q);
    });
  }, [rows, query, activeFilterIdx, quickFilters, searchText]);

  const exportCsv = () => {
    const headers = columns.map((c) => `"${c.header.replace(/"/g, '""')}"`).join(",");
    const body = filtered
      .map((row) => columns.map((c) => `"${c.csvValue(row).replace(/"/g, '""')}"`).join(","))
      .join("\n");
    const blob = new Blob([`${headers}\n${body}`], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = exportFilename;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <span className="inline-flex items-center rounded-full border border-[#9B30FF]/40 bg-[#151323] px-3 py-1 text-[11px] font-medium text-[#C4A5FF]">
            {badge}
          </span>
          <h1 className="mt-2.5 text-2xl font-semibold tracking-tight text-[#F8F7FF]">{title}</h1>
          <p className="mt-1 text-sm text-[#A9A3BD]">{subtitle}</p>
        </div>

        <button
          type="button"
          onClick={exportCsv}
          className="btn-cyber-secondary inline-flex items-center gap-1.5 rounded-xl px-3.5 py-2 text-xs font-medium"
        >
          <Download className="h-3.5 w-3.5" />
          Export CSV ({filtered.length})
        </button>
      </div>

      {/* Filter Toolbar */}
      <div className="cyber-card flex flex-wrap items-center justify-between gap-3 rounded-2xl p-3.5">
        <div className="relative min-w-[240px] flex-1">
          <Search className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-[#B44CFF]" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter inventory by domain, CVE, product, vendor, or source..."
            className="w-full rounded-xl border border-[#302344] bg-[#080810] py-2 pr-3 pl-9 text-xs text-[#F8F7FF] placeholder-[#7B7494] focus:border-[#B44CFF] focus:shadow-[0_0_14px_-4px_rgba(177,65,255,0.5)] focus:outline-none"
          />
        </div>

        {quickFilters.length > 0 && (
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => setActiveFilterIdx(-1)}
              className={`rounded-lg border px-2.5 py-1.5 text-xs font-medium transition ${
                activeFilterIdx === -1
                  ? "border-[#B44CFF] bg-[#9B30FF]/25 text-[#F8F7FF]"
                  : "border-[#302344] bg-[#080810] text-[#A9A3BD] hover:border-[#9B30FF]"
              }`}
            >
              All ({rows.length})
            </button>
            {quickFilters.map((qf, idx) => (
              <button
                key={qf.label}
                type="button"
                onClick={() => setActiveFilterIdx(idx)}
                className={`rounded-lg border px-2.5 py-1.5 text-xs font-medium transition ${
                  activeFilterIdx === idx
                    ? "border-[#D946EF] bg-[#D946EF]/20 text-[#F5D0FE]"
                    : "border-[#302344] bg-[#080810] text-[#A9A3BD] hover:border-[#B44CFF]"
                }`}
              >
                {qf.label}
              </button>
            ))}
          </div>
        )}
      </div>

      {/* Data Table */}
      <div className="cyber-card overflow-hidden rounded-2xl">
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-[#302344] bg-[#10101D] text-[11px] font-semibold uppercase tracking-wider text-[#C4A5FF]">
                {columns.map((col) => (
                  <th
                    key={col.key}
                    className={`px-4 py-3.5 whitespace-nowrap ${col.align === "right" ? "text-right" : "text-left"}`}
                  >
                    {col.header}
                  </th>
                ))}
                <th className="px-4 py-3.5 text-right whitespace-nowrap">Evidence</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#302344]/65">
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={columns.length + 1} className="px-4 py-10 text-center text-xs text-[#A9A3BD]">
                    No records match the current filter criteria.
                  </td>
                </tr>
              ) : (
                filtered.map((row, idx) => (
                  <tr
                    key={idx}
                    onClick={() => onInspect(row)}
                    className="cursor-pointer transition-colors hover:bg-[#1C1830]/80"
                  >
                    {columns.map((col) => (
                      <td
                        key={col.key}
                        className={`px-4 py-3.5 align-middle ${col.align === "right" ? "text-right" : "text-left"}`}
                      >
                        {col.render(row)}
                      </td>
                    ))}
                    <td className="px-4 py-3.5 text-right align-middle">
                      <span className="inline-flex items-center gap-1 rounded-lg border border-[#302344] bg-[#080810] px-2.5 py-1 text-[11px] text-[#C4A5FF] hover:border-[#B44CFF]">
                        <Eye className="h-3 w-3" />
                        Inspect
                      </span>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

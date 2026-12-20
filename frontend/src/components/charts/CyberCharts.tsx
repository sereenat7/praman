"use client";

import React, { useState } from "react";
import type { EnvBreakdownItem, RiskBandItem, SeverityBand, TrendPoint } from "@/lib/types";

export function RiskTrendAreaChart({ data }: { data: TrendPoint[] }) {
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);

  const width = 560;
  const height = 210;
  const padX = 38;
  const padY = 24;
  const innerW = width - padX * 2;
  const innerH = height - padY * 2;

  const points = data.map((d, idx) => {
    const x = padX + (data.length <= 1 ? innerW / 2 : (idx / (data.length - 1)) * innerW);
    const y = padY + ((100 - d.compositeRisk) / 100) * innerH;
    return { ...d, x, y };
  });

  const linePath = points.map((p, idx) => `${idx === 0 ? "M" : "L"} ${p.x.toFixed(1)} ${p.y.toFixed(1)}`).join(" ");
  const areaPath =
    points.length > 0
      ? `${linePath} L ${points[points.length - 1].x.toFixed(1)} ${(height - padY).toFixed(1)} L ${points[0].x.toFixed(1)} ${(height - padY).toFixed(1)} Z`
      : "";

  const activePoint = hoveredIdx !== null ? points[hoveredIdx] : points[points.length - 1];

  return (
    <div className="relative">
      {activePoint && (
        <div className="mb-2 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#302344] bg-[#10101D] px-3 py-1.5 text-xs">
          <span className="font-mono text-[#C4A5FF]">
            {activePoint.runLabel} ({activePoint.timestamp})
          </span>
          <div className="flex items-center gap-4 tabular-nums">
            <span className="text-[#F8F7FF]">
              Risk Score: <strong className="text-[#D946EF]">{activePoint.compositeRisk}</strong>
            </span>
            <span className="text-[#A9A3BD]">
              KEV: <strong className="text-[#FDA4AF]">{activePoint.kevCount}</strong>
            </span>
            <span className="text-[#A9A3BD]">
              Shadow: <strong className="text-[#C4A5FF]">{activePoint.shadowCount}</strong>
            </span>
          </div>
        </div>
      )}

      <svg viewBox={`0 0 ${width} ${height}`} className="h-52 w-full overflow-visible">
        <defs>
          <linearGradient id="purpleAreaGrad" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#B44CFF" stopOpacity="0.45" />
            <stop offset="65%" stopColor="#9B30FF" stopOpacity="0.14" />
            <stop offset="100%" stopColor="#080810" stopOpacity="0.0" />
          </linearGradient>
          <linearGradient id="purpleLineGrad" x1="0" y1="0" x2="1" y2="0">
            <stop offset="0%" stopColor="#9B30FF" />
            <stop offset="55%" stopColor="#B44CFF" />
            <stop offset="100%" stopColor="#D946EF" />
          </linearGradient>
        </defs>

        {/* Muted lavender gridlines */}
        {[25, 50, 75, 100].map((val) => {
          const gy = padY + ((100 - val) / 100) * innerH;
          return (
            <g key={val}>
              <line x1={padX} y1={gy} x2={width - padX} y2={gy} stroke="#302344" strokeDasharray="3 4" strokeWidth="1" />
              <text x={padX - 8} y={gy + 3} textAnchor="end" fill="#A9A3BD" fontSize="10" className="font-mono">
                {val}
              </text>
            </g>
          );
        })}

        {/* Area & Line */}
        {areaPath && <path d={areaPath} fill="url(#purpleAreaGrad)" />}
        {linePath && (
          <path
            d={linePath}
            fill="none"
            stroke="url(#purpleLineGrad)"
            strokeWidth="2.8"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        )}

        {/* Interactive Nodes */}
        {points.map((pt, idx) => {
          const isHovered = hoveredIdx === idx;
          return (
            <g
              key={pt.runLabel}
              className="cursor-pointer"
              onMouseEnter={() => setHoveredIdx(idx)}
              onMouseLeave={() => setHoveredIdx(null)}
            >
              <circle cx={pt.x} cy={pt.y} r={isHovered ? 8 : 5} fill="#D946EF" opacity={isHovered ? 0.35 : 0.15} />
              <circle
                cx={pt.x}
                cy={pt.y}
                r={isHovered ? 4.8 : 3.5}
                fill="#080810"
                stroke="#D946EF"
                strokeWidth="2"
              />
              <text x={pt.x} y={height - 4} textAnchor="middle" fill="#A9A3BD" fontSize="10" className="font-mono">
                {pt.timestamp}
              </text>
            </g>
          );
        })}
      </svg>
    </div>
  );
}

export function EnvBreakdownBars({ items }: { items: EnvBreakdownItem[] }) {
  const max = Math.max(1, ...items.map((i) => i.count));
  return (
    <div className="space-y-3">
      {items.map((item) => {
        const pct = Math.round((item.count / max) * 100);
        const isUnclassified = item.environment.startsWith("Unclassified");
        return (
          <div key={item.environment} className="space-y-1">
            <div className="flex items-center justify-between text-xs">
              <span className={isUnclassified ? "text-[#FDE047]" : "text-[#F8F7FF]"}>
                {isUnclassified ? "Unclassified (<0.75 conf)" : item.environment}
              </span>
              <span className="font-mono font-medium text-[#C4A5FF] tabular-nums">{item.count}</span>
            </div>
            <div className="h-2 w-full overflow-hidden rounded-full bg-[#080810] ring-1 ring-[#302344]">
              <div
                className={`h-full rounded-full transition-all duration-300 ${
                  isUnclassified
                    ? "bg-[#FACC15]"
                    : "bg-gradient-to-r from-[#9B30FF] via-[#B44CFF] to-[#D946EF]"
                }`}
                style={{ width: `${pct}%` }}
              />
            </div>
          </div>
        );
      })}
    </div>
  );
}

export function RiskBandDistribution({ bands }: { bands: RiskBandItem[] }) {
  const total = Math.max(1, bands.reduce((acc, b) => acc + b.count, 0));
  const colorByBand: Record<SeverityBand, string> = {
    CRITICAL: "bg-[#F43F5E]",
    HIGH: "bg-[#FB923C]",
    MEDIUM: "bg-[#FACC15]",
    LOW: "bg-[#9B30FF]",
  };
  const textByBand: Record<SeverityBand, string> = {
    CRITICAL: "text-[#FDA4AF]",
    HIGH: "text-[#FDBA74]",
    MEDIUM: "text-[#FDE047]",
    LOW: "text-[#C4A5FF]",
  };

  return (
    <div className="space-y-4">
      <div className="flex h-3 w-full overflow-hidden rounded-full bg-[#080810] p-0.5 ring-1 ring-[#302344]">
        {bands.map((b) => (
          <div
            key={b.band}
            className={`${colorByBand[b.band]} h-full first:rounded-l-full last:rounded-r-full`}
            style={{ width: `${(b.count / total) * 100}%` }}
            title={`${b.label}: ${b.count}`}
          />
        ))}
      </div>

      <div className="grid grid-cols-2 gap-2.5">
        {bands.map((b) => (
          <div key={b.band} className="rounded-xl border border-[#302344] bg-[#10101D] px-3 py-2">
            <div className="flex items-center justify-between">
              <span className={`text-[11px] font-semibold ${textByBand[b.band]}`}>{b.band}</span>
              <span className="font-mono text-sm font-bold text-[#F8F7FF] tabular-nums">{b.count}</span>
            </div>
            <p className="mt-0.5 text-[10px] text-[#A9A3BD]">{b.label}</p>
          </div>
        ))}
      </div>
    </div>
  );
}

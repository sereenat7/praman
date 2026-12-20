import React from "react";
import { SAFE_COLOR, TIER_META } from "@/lib/format";
import type { Tier } from "@/lib/types";

/** Environment counts as labelled bars (their original style). */
export function EnvBreakdownBars({ items }: { items: { environment: string; count: number }[] }) {
  const max = Math.max(1, ...items.map((i) => i.count));
  return (
    <div className="space-y-3">
      {items.map((item) => {
        const unclassified = item.environment.startsWith("Unclassified");
        return (
          <div key={item.environment} className="space-y-1">
            <div className="flex items-center justify-between text-xs">
              <span className={unclassified ? "text-[#FDE047]" : "text-[#F8F7FF]"}>{item.environment}</span>
              <span className="font-mono font-medium text-[#C4A5FF] tabular-nums">{item.count}</span>
            </div>
            <div className="h-2 w-full overflow-hidden rounded-full bg-[#080810] ring-1 ring-[#302344]">
              <div
                className={`h-full rounded-full ${unclassified ? "bg-[#FACC15]" : "bg-gradient-to-r from-[#9B30FF] via-[#B44CFF] to-[#D946EF]"}`}
                style={{ width: `${Math.round((item.count / max) * 100)}%` }}
              />
            </div>
          </div>
        );
      })}
    </div>
  );
}

/** The SSVC tier distribution: colour + icon + name + count, never colour alone. */
export function TierDistribution({ counts }: { counts: Record<string, number> }) {
  const order = ["Act", "Attend", "Track*", "Track", "Suppressed", "Resolved"];
  const max = Math.max(1, ...order.map((k) => counts[k] ?? 0));
  return (
    <ul className="space-y-3" data-testid="tier-bars">
      {order.map((name) => {
        const count = counts[name] ?? 0;
        const meta = TIER_META[name as Tier];
        const color = meta?.color ?? SAFE_COLOR;
        return (
          <li key={name} className="space-y-1">
            <div className="flex items-center justify-between text-xs">
              <span className="whitespace-nowrap" style={{ color }}>
                <span aria-hidden="true">{meta?.icon ?? "✓"}</span> {name}
              </span>
              <span className="font-mono font-medium text-[#F8F7FF] tabular-nums">{count}</span>
            </div>
            <div className="h-2 w-full overflow-hidden rounded-full bg-[#080810] ring-1 ring-[#302344]" aria-hidden="true">
              <div className="h-full rounded-full" style={{ width: `${(count / max) * 100}%`, background: color }} />
            </div>
          </li>
        );
      })}
    </ul>
  );
}

/** Sum of open findings' raw Expected Risk per run. */
export function ExpectedRiskTrend({ points }: { points: { run: string; total: number }[] }) {
  if (points.length === 0) return <p className="text-sm text-[#A9A3BD]">No trend yet.</p>;
  const w = 420;
  const h = 120;
  const pad = 8;
  const max = Math.max(1, ...points.map((p) => p.total));
  const step = points.length > 1 ? (w - pad * 2) / (points.length - 1) : 0;
  const xy = points.map((p, i) => [pad + i * step, h - pad - (p.total / max) * (h - pad * 2)] as const);
  const line = xy.map(([x, y]) => `${x.toFixed(1)},${y.toFixed(1)}`).join(" ");
  const area = `${pad},${h - pad} ${line} ${(pad + (points.length - 1) * step).toFixed(1)},${h - pad}`;
  return (
    <svg role="img" aria-label="Expected Risk trend across recent runs" viewBox={`0 0 ${w} ${h}`} className="w-full">
      <defs>
        <linearGradient id="trend-fill" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor="#B44CFF" stopOpacity="0.45" />
          <stop offset="100%" stopColor="#B44CFF" stopOpacity="0" />
        </linearGradient>
      </defs>
      <polygon points={area} fill="url(#trend-fill)" />
      <polyline points={line} fill="none" stroke="#D946EF" strokeWidth="2" />
      {xy.map(([x, y], i) => (
        <circle key={i} cx={x} cy={y} r="3" fill="#D946EF">
          <title>{`${points[i]?.run}: ${points[i]?.total.toFixed(2)}`}</title>
        </circle>
      ))}
    </svg>
  );
}

export interface ReliabilityBin {
  range: string;
  count: number;
  mean_confidence: string;
  accuracy: string;
}

/** Reliability diagram: points on the diagonal mean reported confidence matches reality. */
export function ReliabilityChart({ bins, title }: { bins: ReliabilityBin[]; title: string }) {
  const size = 180;
  const pts = bins.filter((b) => b.count > 0 && b.mean_confidence !== "n/a" && b.accuracy !== "n/a");
  return (
    <figure>
      <svg role="img" aria-label={title} width={size} height={size} className="rounded-xl border border-[#302344] bg-[#080810]">
        <line x1="0" y1={size} x2={size} y2="0" stroke="#7B7494" strokeDasharray="4 4" />
        {pts.map((b) => (
          <circle key={b.range} cx={Number(b.mean_confidence) * size} cy={size - Number(b.accuracy) * size} r={3 + Math.min(b.count, 12) / 2} fill="#B44CFF" fillOpacity="0.7">
            <title>{`confidence ${b.mean_confidence}, accuracy ${b.accuracy} (${b.count})`}</title>
          </circle>
        ))}
      </svg>
      <figcaption className="mt-1 text-[11px] text-[#7B7494]">x: reported confidence · y: observed accuracy</figcaption>
    </figure>
  );
}

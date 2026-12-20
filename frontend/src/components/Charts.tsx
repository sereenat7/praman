import { TIER_META } from "@/lib/format";
import type { Tier } from "@/lib/types";

/** Tier distribution as labelled bars: colour + icon + name + count, never colour alone. */
export function TierBars({ counts }: { counts: Record<string, number> }) {
  const order = ["Act", "Attend", "Track*", "Track", "Suppressed", "Resolved"];
  const max = Math.max(1, ...order.map((k) => counts[k] ?? 0));
  return (
    <ul className="flex flex-col gap-2" data-testid="tier-bars">
      {order.map((name) => {
        const count = counts[name] ?? 0;
        const meta = TIER_META[name as Tier];
        const color = meta?.color ?? "var(--status-safe)";
        return (
          <li key={name} className="flex items-center gap-3">
            <span className="w-28 shrink-0 whitespace-nowrap text-[13px]" style={{ color }}>
              <span aria-hidden="true">{meta?.icon ?? "✓"}</span> {name}
            </span>
            <span className="h-3 flex-1 overflow-hidden rounded bg-elevated" aria-hidden="true">
              <span className="block h-full" style={{ width: `${(count / max) * 100}%`, background: color }} />
            </span>
            <span className="num w-8 text-right text-[13px]">{count}</span>
          </li>
        );
      })}
    </ul>
  );
}

export function Sparkline({ values, label }: { values: number[]; label: string }) {
  if (values.length === 0) return <p className="text-ink-2">No trend yet.</p>;
  const w = 220;
  const h = 48;
  const max = Math.max(...values, 1);
  const step = values.length > 1 ? w / (values.length - 1) : 0;
  const points = values.map((v, i) => `${(i * step).toFixed(1)},${(h - (v / max) * (h - 6) - 3).toFixed(1)}`);
  return (
    <svg role="img" aria-label={label} width={w} height={h} className="overflow-visible">
      <polyline fill="none" stroke="var(--accent-primary)" strokeWidth="2" points={points.join(" ")} />
      {values.map((v, i) => (
        <circle key={i} cx={i * step} cy={h - (v / max) * (h - 6) - 3} r="2.5" fill="var(--accent-primary)" />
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
      <svg role="img" aria-label={title} width={size} height={size} className="rounded border border-line bg-surface">
        <line x1="0" y1={size} x2={size} y2="0" stroke="var(--text-muted)" strokeDasharray="4 4" />
        {pts.map((b) => (
          <circle
            key={b.range}
            cx={Number(b.mean_confidence) * size}
            cy={size - Number(b.accuracy) * size}
            r={3 + Math.min(b.count, 12) / 2}
            fill="var(--accent-primary)"
            fillOpacity="0.7"
          >
            <title>{`confidence ${b.mean_confidence}, accuracy ${b.accuracy} (${b.count})`}</title>
          </circle>
        ))}
      </svg>
      <figcaption className="mt-1 text-xs text-ink-3">x: reported confidence · y: observed accuracy</figcaption>
    </figure>
  );
}

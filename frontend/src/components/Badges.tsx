import { TIER_META, flagLabel, riskDisplay, tierOrStatus } from "@/lib/format";
import type { Status, Tier } from "@/lib/types";

/** Every badge pairs colour with an icon and a text label: never colour alone (WCAG AA). */
function Chip({
  color,
  icon,
  children,
  title,
  dashed = false,
  testId,
}: {
  color: string;
  icon: string;
  children: React.ReactNode;
  title?: string;
  dashed?: boolean;
  testId?: string;
}) {
  return (
    <span
      title={title}
      data-testid={testId}
      className="inline-flex items-center gap-1 whitespace-nowrap rounded px-1.5 py-0.5 text-xs font-medium"
      style={{
        color,
        border: `1px ${dashed ? "dashed" : "solid"} ${color}`,
        background: `color-mix(in srgb, ${color} 12%, transparent)`,
      }}
    >
      <span aria-hidden="true">{icon}</span>
      {children}
    </span>
  );
}

export function SsvcBadge({ tier, status }: { tier: Tier | null; status: Status }) {
  const label = tierOrStatus(tier, status);
  if (status === "Suppressed" || status === "Resolved") {
    return (
      <Chip color="var(--status-safe)" icon="✓" testId="ssvc-badge" title={`${status} by a human-accepted VEX statement`}>
        {label}
      </Chip>
    );
  }
  if (tier === null) {
    return (
      <Chip color="var(--text-muted)" icon="–" testId="ssvc-badge" title="Not scored as risk">
        Unscored
      </Chip>
    );
  }
  const meta = TIER_META[tier];
  return (
    <Chip color={meta.color} icon={meta.icon} testId="ssvc-badge" title={meta.meaning}>
      {label}
    </Chip>
  );
}

export function RiskBadge({
  shown,
  raw,
  zeroReason,
}: {
  shown: number | null | undefined;
  raw: string | null | undefined;
  zeroReason?: string | null;
}) {
  const view = riskDisplay(shown, raw, zeroReason);
  return (
    <span className="num inline-flex items-baseline gap-1.5" data-testid="risk-badge">
      <span className="font-semibold">{view.primary}</span>
      {view.raw !== null && <span className="mono text-xs text-ink-3">raw {view.raw}</span>}
      {view.reason && <span className="text-xs text-ink-2">({view.reason})</span>}
    </span>
  );
}

export function AiDiscountChip({ withoutAi }: { withoutAi: string }) {
  return (
    <Chip color="var(--accent-ai)" icon="✦" testId="ai-chip" title={`Undiscounted Expected Risk ${withoutAi}`}>
      AI discounted
    </Chip>
  );
}

export function KevBadge() {
  return (
    <Chip color="var(--sev-critical)" icon="⚑" testId="kev-badge" title="Listed in CISA KEV or the ENISA exploited list">
      KEV
    </Chip>
  );
}

export function MaliciousBadge({ label, source, id }: { label: string; source: string; id: string }) {
  const heuristic = label === "Heuristic";
  return (
    <Chip
      color={heuristic ? "var(--sev-high)" : "var(--sev-critical)"}
      icon="☠"
      testId="malicious-badge"
      title={heuristic ? "A heuristic, never proof of malice" : "Matched an OSSF malicious-package record"}
    >
      {label} · {source === "OSSF" ? `OSSF ${id}` : source}
    </Chip>
  );
}

export function LicenseBadge({ spdx, policy }: { spdx: string; policy: string }) {
  const color =
    policy.toLowerCase() === "denied"
      ? "var(--sev-high)"
      : policy.toLowerCase() === "review"
        ? "var(--sev-medium)"
        : "var(--text-secondary)";
  return (
    <Chip color={color} icon="§" testId="license-badge" title="Dependency-Track license policy result">
      {spdx} · {policy}
    </Chip>
  );
}

export function BackportBadge() {
  return (
    <Chip color="var(--accent-telemetry)" icon="↺" testId="backport-badge" title="A distro advisory says the installed build is fixed; a VEX draft awaits an analyst">
      Backport? · VEX draft
    </Chip>
  );
}

export function LeadBadge({ status }: { status: string }) {
  if (status === "LEAD_UNCORROBORATED") {
    return (
      <Chip color="var(--status-lead)" icon="?" dashed testId="lead-badge" title="Never affects any score until an analyst corroborates it">
        Uncorroborated lead
      </Chip>
    );
  }
  if (status === "CORROBORATED") {
    return (
      <Chip color="var(--sev-high)" icon="✓" testId="lead-badge">
        Corroborated
      </Chip>
    );
  }
  return (
    <Chip color="var(--text-muted)" icon="×" testId="lead-badge">
      Dismissed
    </Chip>
  );
}

export function AiDraftBadge() {
  return (
    <Chip color="var(--accent-ai)" icon="✦" testId="ai-draft" title="Drafted by the private LLM; an analyst must review it">
      AI draft
    </Chip>
  );
}

export function FlagChips({ flags }: { flags: string[] }) {
  const shown = flags.filter((f) => f !== "ai_discounted");
  if (shown.length === 0) return null;
  return (
    <span className="flex flex-wrap gap-1">
      {shown.map((f) => (
        <span key={f} className="rounded bg-elevated px-1.5 py-0.5 text-xs text-ink-2">
          {flagLabel(f)}
        </span>
      ))}
    </span>
  );
}

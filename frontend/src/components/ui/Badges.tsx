import React from "react";
import {
  Bug,
  CheckCircle2,
  CircleHelp,
  Flag,
  HelpCircle,
  RotateCcw,
  ScrollText,
  ShieldCheck,
  Skull,
  Sparkles,
} from "lucide-react";
import { SAFE_COLOR, TIER_META, confidenceText, flagLabel, riskDisplay, tierOrStatus } from "@/lib/format";
import type { EnvironmentClass, Status, Tier } from "@/lib/types";

/** Every badge pairs colour with an icon and a text label: never colour alone. */
function Chip({
  color,
  icon,
  children,
  title,
  dashed = false,
  testId,
}: {
  color: string;
  icon: React.ReactNode;
  children: React.ReactNode;
  title?: string;
  dashed?: boolean;
  testId?: string;
}) {
  return (
    <span
      title={title}
      data-testid={testId}
      className="inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-xs font-medium whitespace-nowrap"
      style={{
        color,
        border: `1px ${dashed ? "dashed" : "solid"} ${color}66`,
        background: `${color}1f`,
      }}
    >
      {icon}
      {children}
    </span>
  );
}

export function SsvcBadge({ tier, status }: { tier: Tier | null; status: Status }) {
  const label = tierOrStatus(tier, status);
  if (status === "Suppressed" || status === "Resolved") {
    return (
      <Chip color={SAFE_COLOR} icon={<CheckCircle2 className="h-3.5 w-3.5" />} testId="ssvc-badge" title={`${status} by a human-accepted VEX statement`}>
        {label}
      </Chip>
    );
  }
  if (tier === null) {
    return (
      <Chip color="#A9A3BD" icon={<CircleHelp className="h-3.5 w-3.5" />} testId="ssvc-badge" title="Not scored as risk">
        Unscored
      </Chip>
    );
  }
  const meta = TIER_META[tier];
  return (
    <Chip color={meta.color} icon={<span aria-hidden="true">{meta.icon}</span>} testId="ssvc-badge" title={meta.meaning}>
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
    <span className="inline-flex items-baseline gap-1.5 font-mono tabular-nums" data-testid="risk-badge">
      <span className="text-sm font-semibold text-[#F8F7FF]">{view.primary}</span>
      {view.raw !== null && <span className="text-[10px] text-[#7B7494]">raw {view.raw}</span>}
      {view.reason && <span className="text-[10px] text-[#A9A3BD]">({view.reason})</span>}
    </span>
  );
}

export function AiDiscountChip({ withoutAi }: { withoutAi: string }) {
  return (
    <Chip color="#B44CFF" icon={<Sparkles className="h-3.5 w-3.5" />} testId="ai-chip" title={`Undiscounted Expected Risk ${withoutAi}`}>
      AI discounted
    </Chip>
  );
}

export function KevBadge() {
  return (
    <Chip color="#F43F5E" icon={<Flag className="h-3.5 w-3.5" />} testId="kev-badge" title="Listed in CISA KEV or the ENISA exploited list">
      KEV
    </Chip>
  );
}

export function MaliciousBadge({ label, source, id }: { label: string; source: string; id: string }) {
  const heuristic = label === "Heuristic";
  return (
    <Chip
      color={heuristic ? "#FB923C" : "#F43F5E"}
      icon={<Skull className="h-3.5 w-3.5" />}
      testId="malicious-badge"
      title={heuristic ? "A heuristic, never proof of malice" : "Matched an OSSF malicious-package record"}
    >
      {label} · {source === "OSSF" ? `OSSF ${id}` : source}
    </Chip>
  );
}

export function LicenseBadge({ spdx, policy }: { spdx: string; policy: string }) {
  const color = policy.toLowerCase() === "denied" ? "#FB923C" : policy.toLowerCase() === "review" ? "#FACC15" : "#A9A3BD";
  return (
    <Chip color={color} icon={<ScrollText className="h-3.5 w-3.5" />} testId="license-badge" title="Dependency-Track license policy result">
      {spdx} · {policy}
    </Chip>
  );
}

export function BackportBadge() {
  return (
    <Chip color="#22D3EE" icon={<RotateCcw className="h-3.5 w-3.5" />} testId="backport-badge" title="A distro advisory says the installed build is fixed; a VEX draft awaits an analyst">
      Backport? · VEX draft
    </Chip>
  );
}

export function LeadBadge({ status }: { status: string }) {
  if (status === "LEAD_UNCORROBORATED") {
    return (
      <Chip color="#A9A3BD" icon={<HelpCircle className="h-3.5 w-3.5" />} dashed testId="lead-badge" title="Never affects any score until an analyst corroborates it">
        Uncorroborated lead
      </Chip>
    );
  }
  if (status === "CORROBORATED") {
    return (
      <Chip color="#FB923C" icon={<CheckCircle2 className="h-3.5 w-3.5" />} testId="lead-badge">
        Corroborated
      </Chip>
    );
  }
  return (
    <Chip color="#7B7494" icon={<Bug className="h-3.5 w-3.5" />} testId="lead-badge">
      Dismissed
    </Chip>
  );
}

export function AiDraftBadge() {
  return (
    <Chip color="#B44CFF" icon={<Sparkles className="h-3.5 w-3.5" />} testId="ai-draft" title="Drafted by the private LLM; an analyst must review it">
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
        <span key={f} className="rounded-md border border-[#302344] bg-[#080810] px-1.5 py-0.5 text-[11px] text-[#A9A3BD]">
          {flagLabel(f)}
        </span>
      ))}
    </span>
  );
}

export function EnvBadge({ env }: { env: EnvironmentClass | string }) {
  const isUnclassified = env.startsWith("Unclassified");
  const cls =
    env === "Prod"
      ? "border-[#D946EF]/45 bg-[#D946EF]/15 text-[#F5D0FE]"
      : env === "UAT" || env === "QA"
        ? "border-[#9B30FF]/45 bg-[#9B30FF]/15 text-[#C4A5FF]"
        : isUnclassified
          ? "border-[#FACC15]/35 bg-[#FACC15]/10 text-[#FDE047]"
          : "border-[#302344] bg-[#1C1830] text-[#A9A3BD]";

  return (
    <span className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-xs font-medium ${cls}`}>
      {isUnclassified ? <HelpCircle className="h-3 w-3" /> : <Sparkles className="h-3 w-3 text-[#B44CFF]" />}
      {isUnclassified ? "Unclassified" : env}
    </span>
  );
}

export function ConfidenceMeter({ value }: { value: string | number | null | undefined }) {
  const text = confidenceText(value);
  const pct = text === "—" ? 0 : Math.round(Number(text) * 100);
  return (
    <div className="flex items-center gap-2" data-testid="confidence-meter">
      <div className="h-1.5 w-16 overflow-hidden rounded-full bg-[#080810] ring-1 ring-[#302344]" aria-hidden="true">
        <div className="h-full rounded-full bg-gradient-to-r from-[#9B30FF] via-[#B44CFF] to-[#D946EF]" style={{ width: `${pct}%` }} />
      </div>
      <span className="font-mono text-xs text-[#C4A5FF] tabular-nums">{text}</span>
    </div>
  );
}

export function PolicyStatusPill({ scope, passiveOnly }: { scope: string; passiveOnly: boolean }) {
  return (
    <span
      data-testid="policy-lock"
      className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-medium ${
        passiveOnly
          ? "border-[#10B981]/40 bg-[#10B981]/12 text-[#6EE7B7]"
          : "border-[#F43F5E]/40 bg-[#F43F5E]/15 text-[#FDA4AF]"
      }`}
    >
      <ShieldCheck className="h-3.5 w-3.5" />
      <span className="font-mono">{scope}</span>
      <span className="opacity-70">•</span>
      <span>{passiveOnly ? "PASSIVE_ONLY=true" : "ACTIVE LAB"}</span>
    </span>
  );
}

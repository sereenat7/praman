import React from "react";
import { AlertTriangle, CheckCircle2, HelpCircle, ShieldAlert, ShieldCheck, Sparkles } from "lucide-react";
import type { EnvironmentClass, SeverityBand } from "@/lib/types";

export function scoreToBand(score: number): SeverityBand {
  if (score >= 90) return "CRITICAL";
  if (score >= 70) return "HIGH";
  if (score >= 40) return "MEDIUM";
  return "LOW";
}

export function SeverityBadge({ band, label }: { band: SeverityBand; label?: string }) {
  const styles: Record<SeverityBand, { cls: string; icon: React.ReactNode; text: string }> = {
    CRITICAL: {
      cls: "border-[#F43F5E]/40 bg-[#F43F5E]/15 text-[#FDA4AF]",
      icon: <ShieldAlert className="h-3.5 w-3.5 text-[#F43F5E]" />,
      text: label ?? "Critical",
    },
    HIGH: {
      cls: "border-[#FB923C]/40 bg-[#FB923C]/15 text-[#FDBA74]",
      icon: <AlertTriangle className="h-3.5 w-3.5 text-[#FB923C]" />,
      text: label ?? "High",
    },
    MEDIUM: {
      cls: "border-[#FACC15]/40 bg-[#FACC15]/12 text-[#FDE047]",
      icon: <AlertTriangle className="h-3.5 w-3.5 text-[#FACC15]" />,
      text: label ?? "Medium",
    },
    LOW: {
      cls: "border-[#C4A5FF]/35 bg-[#9B30FF]/15 text-[#C4A5FF]",
      icon: <CheckCircle2 className="h-3.5 w-3.5 text-[#C4A5FF]" />,
      text: label ?? "Low",
    },
  };
  const cfg = styles[band];
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium ${cfg.cls}`}>
      {cfg.icon}
      {cfg.text}
    </span>
  );
}

export function RiskScorePill({ score }: { score: number }) {
  const band = scoreToBand(score);
  const colorMap: Record<SeverityBand, string> = {
    CRITICAL: "text-[#FDA4AF] border-[#F43F5E]/45 bg-[#F43F5E]/15",
    HIGH: "text-[#FDBA74] border-[#FB923C]/45 bg-[#FB923C]/15",
    MEDIUM: "text-[#FDE047] border-[#FACC15]/40 bg-[#FACC15]/12",
    LOW: "text-[#C4A5FF] border-[#302344] bg-[#1C1830]",
  };
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 font-mono text-xs font-semibold tabular-nums ${colorMap[band]}`}
    >
      <span>{score.toFixed(0)}</span>
      <span className="text-[10px] opacity-80">{band}</span>
    </span>
  );
}

export function EnvBadge({ env }: { env: EnvironmentClass }) {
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

export function ConfidenceMeter({ value }: { value: number }) {
  const pct = Math.max(0, Math.min(100, Math.round(value * 100)));
  return (
    <div className="flex items-center gap-2">
      <div className="h-1.5 w-16 overflow-hidden rounded-full bg-[#080810] ring-1 ring-[#302344]">
        <div
          className="h-full rounded-full bg-gradient-to-r from-[#9B30FF] via-[#B44CFF] to-[#D946EF]"
          style={{ width: `${pct}%` }}
        />
      </div>
      <span className="font-mono text-xs text-[#C4A5FF] tabular-nums">{value.toFixed(2)}</span>
    </div>
  );
}

export function PolicyStatusPill({ scope, passiveOnly }: { scope: string; passiveOnly: boolean }) {
  return (
    <span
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

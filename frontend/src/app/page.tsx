"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import {
  Activity,
  ArrowRight,
  ArrowUpRight,
  FileDiff,
  Globe,
  Network,
  Package,
  Radar,
  ShieldAlert,
  Sparkles,
  Waypoints,
} from "lucide-react";
import { EnvBreakdownBars, RiskBandDistribution, RiskTrendAreaChart } from "@/components/charts/CyberCharts";
import { usePraman } from "@/components/providers/PramanProvider";
import { RiskScorePill, SeverityBadge } from "@/components/ui/Badges";
import { getExecutiveDashboard } from "@/lib/api";
import { PREVIEW_DASHBOARD } from "@/lib/previewData";
import type { ExecutiveDashboardData } from "@/lib/types";

export default function ExecutiveOverviewPage() {
  const { role } = usePraman();
  const [data, setData] = useState<ExecutiveDashboardData>(PREVIEW_DASHBOARD);

  useEffect(() => {
    let active = true;
    void getExecutiveDashboard(role).then((res) => {
      if (active) setData(res.data);
    });
    return () => {
      active = false;
    };
  }, [role]);

  const kpiCards = [
    {
      label: "External Assets",
      value: data.kpis.totalAssets,
      sub: `${data.kpis.shadowAssets} shadow assets attributed`,
      icon: Globe,
      href: "/inventories/assets",
      accent: "text-[#C4A5FF]",
    },
    {
      label: "Discovered APIs",
      value: data.kpis.totalApis,
      sub: `${data.kpis.shadowApis} undocumented shadow APIs`,
      icon: Waypoints,
      href: "/inventories/apis",
      accent: "text-[#D946EF]",
    },
    {
      label: "KEV / High-EPSS CVEs",
      value: data.kpis.kevFindings,
      sub: `${data.kpis.highEpssFindings} high-EPSS · ${data.kpis.suppressedFalsePositives} suppressed`,
      icon: ShieldAlert,
      href: "/inventories/vulns",
      accent: "text-[#FDA4AF]",
    },
    {
      label: "Third-Party Vendors",
      value: data.kpis.thirdParties,
      sub: "CDN, OSS, Payment & Cloud feeds",
      icon: Package,
      href: "/inventories/third-parties",
      accent: "text-[#B44CFF]",
    },
  ];

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <div className="inline-flex items-center gap-2 rounded-full border border-[#9B30FF]/40 bg-[#151323] px-3 py-1 text-[11px] font-medium text-[#C4A5FF]">
            <Sparkles className="h-3.5 w-3.5 text-[#D946EF]" />
            Snapshot {data.runLabel} · Scope {data.targetScope}
          </div>
          <h1 className="mt-2.5 text-2xl font-semibold tracking-tight text-[#F8F7FF]">
            Executive Attack Surface Overview
          </h1>
          <p className="mt-1 text-sm text-[#A9A3BD]">
            Unified passive external discovery, API shadow detection, SSVC/EPSS risk prioritization, and supply-chain blast radius.
          </p>
        </div>

        {/* Composite Posture Card */}
        <div className="cyber-card flex items-center gap-4 rounded-2xl px-5 py-3.5 shadow-[0_0_28px_-10px_rgba(177,65,255,0.45)]">
          <div>
            <p className="text-[11px] font-medium uppercase tracking-wider text-[#A9A3BD]">Composite Bank Risk</p>
            <div className="mt-1 flex items-baseline gap-2.5">
              <span className="font-mono text-3xl font-bold text-[#F8F7FF] tabular-nums">
                {data.compositeRiskScore}
              </span>
              <span className="font-mono text-xs text-[#A9A3BD]">/ 100</span>
              <span className="inline-flex items-center gap-0.5 rounded-md bg-[#F43F5E]/15 px-1.5 py-0.5 font-mono text-xs text-[#FDA4AF] tabular-nums">
                <ArrowUpRight className="h-3 w-3" />+{data.riskDelta}
              </span>
            </div>
          </div>
          <div className="h-10 w-px bg-[#302344]" />
          <Link
            href="/graph"
            className="inline-flex items-center gap-1.5 text-xs font-medium text-[#C4A5FF] hover:text-[#F8F7FF]"
          >
            <Network className="h-4 w-4 text-[#D946EF]" />
            Trace Paths
          </Link>
        </div>
      </div>

      {/* KPI Metric Cards */}
      <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {kpiCards.map((card) => {
          const Icon = card.icon;
          return (
            <Link
              key={card.label}
              href={card.href}
              className="cyber-card cyber-card-interactive group rounded-2xl p-5"
            >
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-[#A9A3BD]">{card.label}</span>
                <span className="flex h-8 w-8 items-center justify-center rounded-xl border border-[#302344] bg-[#10101D] group-hover:border-[#B44CFF]/60">
                  <Icon className={`h-4 w-4 ${card.accent}`} />
                </span>
              </div>
              <p className="mt-3 font-mono text-3xl font-bold text-[#F8F7FF] tabular-nums">{card.value}</p>
              <div className="mt-2 flex items-center justify-between text-xs text-[#A9A3BD]">
                <span>{card.sub}</span>
                <ArrowRight className="h-3.5 w-3.5 text-[#B44CFF] opacity-0 transition group-hover:translate-x-0.5 group-hover:opacity-100" />
              </div>
            </Link>
          );
        })}
      </section>

      {/* Charts Row */}
      <section className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <div className="cyber-card rounded-2xl p-5 lg:col-span-6">
          <div className="mb-3 flex items-center justify-between">
            <div>
              <h2 className="flex items-center gap-2 text-sm font-semibold text-[#F8F7FF]">
                <Activity className="h-4 w-4 text-[#B44CFF]" />
                Risk Posture & KEV Exposure Trend
              </h2>
              <p className="text-xs text-[#A9A3BD]">Immutable snapshot progression across Temporal discovery runs</p>
            </div>
          </div>
          <RiskTrendAreaChart data={data.riskTrend} />
        </div>

        <div className="cyber-card rounded-2xl p-5 lg:col-span-3">
          <h2 className="text-sm font-semibold text-[#F8F7FF]">Hybrid Env Classification</h2>
          <p className="mb-4 text-xs text-[#A9A3BD]">Snorkel → GLiClass/SetFit → VPC LLM</p>
          <EnvBreakdownBars items={data.envBreakdown} />
        </div>

        <div className="cyber-card rounded-2xl p-5 lg:col-span-3">
          <h2 className="text-sm font-semibold text-[#F8F7FF]">SSVC Urgency Bands</h2>
          <p className="mb-4 text-xs text-[#A9A3BD]">EPSS + KEV + Attack-Path Bayesian Score</p>
          <RiskBandDistribution bands={data.riskBands} />
        </div>
      </section>

      {/* Bottom Row: Top Attack Paths & Recent Structural Diffs */}
      <section className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <div className="cyber-card rounded-2xl p-5 lg:col-span-7">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="flex items-center gap-2 text-sm font-semibold text-[#F8F7FF]">
                <Radar className="h-4 w-4 text-[#D946EF]" />
                Priority Multi-Hop Attack Paths
              </h2>
              <p className="text-xs text-[#A9A3BD]">Highest-probability routes from internet edge to critical CVEs</p>
            </div>
            <Link href="/graph" className="text-xs font-medium text-[#C4A5FF] hover:text-[#F8F7FF]">
              Open WebGL Graph →
            </Link>
          </div>

          <div className="mt-4 space-y-3">
            {data.topAttackPaths.map((path) => (
              <div
                key={path.pathKey}
                className="rounded-xl border border-[#302344] bg-[#10101D] p-4 transition hover:border-[#B44CFF]/60"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-sm font-medium text-[#F8F7FF]">{path.title}</span>
                  <div className="flex items-center gap-2">
                    <SeverityBadge band={path.maxRiskScore >= 90 ? "CRITICAL" : "HIGH"} />
                    <RiskScorePill score={path.maxRiskScore} />
                  </div>
                </div>
                <p className="mt-2 text-xs leading-relaxed text-[#A9A3BD]">{path.narrative}</p>
                <div className="mt-2.5 flex flex-wrap items-center gap-3 font-mono text-[11px] text-[#C4A5FF]">
                  <span>Entry: {path.entryAsset}</span>
                  <span>•</span>
                  <span>Target: {path.targetAsset}</span>
                  <span>•</span>
                  <span>{path.hops} hops</span>
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="cyber-card rounded-2xl p-5 lg:col-span-5">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="flex items-center gap-2 text-sm font-semibold text-[#F8F7FF]">
                <FileDiff className="h-4 w-4 text-[#B44CFF]" />
                Recent Snapshot Diffs (T5.2)
              </h2>
              <p className="text-xs text-[#A9A3BD]">Structural changes dispatched to SIEM / Jira</p>
            </div>
            <Link href="/diffs" className="text-xs font-medium text-[#C4A5FF] hover:text-[#F8F7FF]">
              All diffs →
            </Link>
          </div>

          <div className="mt-4 space-y-2.5">
            {data.recentDiffs.map((d, i) => (
              <div
                key={`${d.entityName}-${i}`}
                className="rounded-xl border border-[#302344] bg-[#10101D] p-3.5 transition hover:border-[#9B30FF]/60"
              >
                <div className="flex items-center justify-between gap-2">
                  <span
                    className={`rounded px-2 py-0.5 font-mono text-[10px] font-semibold ${
                      d.changeType === "ADDED"
                        ? "bg-[#D946EF]/20 text-[#F5D0FE]"
                        : d.changeType === "REMOVED"
                          ? "bg-[#F43F5E]/20 text-[#FDA4AF]"
                          : "bg-[#9B30FF]/20 text-[#C4A5FF]"
                    }`}
                  >
                    {d.changeType} · {d.entityType}
                  </span>
                  <span className="text-[11px] text-[#6EE7B7]">{d.webhookStatus}</span>
                </div>
                <p className="mt-1.5 truncate font-mono text-xs font-medium text-[#F8F7FF]">{d.entityName}</p>
                <p className="mt-1 text-xs text-[#A9A3BD]">{d.detail}</p>
              </div>
            ))}
          </div>
        </div>
      </section>
    </div>
  );
}

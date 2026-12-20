"use client";

import React from "react";
import Link from "next/link";
import { Crosshair, Flag, Globe, TrendingUp } from "lucide-react";
import { EnvBreakdownBars, ExpectedRiskTrend, TierDistribution } from "@/components/charts/CyberCharts";
import { DataState } from "@/components/ui/DataState";
import type { Executive } from "@/lib/types";
import { useApi } from "@/lib/useApi";

function Kpi({ label, value, hint, icon: Icon }: { label: string; value: React.ReactNode; hint?: string; icon: React.ComponentType<{ className?: string }> }) {
  return (
    <div className="cyber-card rounded-2xl p-5" data-testid="stat-card">
      <div className="flex items-center justify-between">
        <p className="text-[11px] font-semibold uppercase tracking-wider text-[#C4A5FF]">{label}</p>
        <Icon className="h-4 w-4 text-[#B44CFF]" />
      </div>
      <p className="mt-2 font-mono text-3xl font-semibold text-[#F8F7FF] tabular-nums">{value}</p>
      {hint && <p className="mt-1 text-[11px] text-[#A9A3BD]">{hint}</p>}
    </div>
  );
}

function Overview({ d }: { d: Executive }) {
  const envItems = Object.entries(d.environments).map(([environment, count]) => ({ environment, count }));
  const envTotal = envItems.reduce((n, e) => n + e.count, 0);
  const trend = d.risk_trend.map((t) => ({ run: t.run, total: Number(t.total_risk) }));
  const last = d.risk_trend.at(-1);
  return (
    <div className="space-y-6">
      <header>
        <span className="inline-flex rounded-full border border-[#9B30FF]/40 bg-[#151323] px-3 py-1 text-[11px] font-medium text-[#C4A5FF]">
          Latest {d.run_status.toLowerCase()} run · {d.run}
        </span>
        <h1 className="mt-2.5 text-2xl font-semibold tracking-tight text-[#F8F7FF]">Executive Overview</h1>
        <p className="mt-1 text-sm text-[#A9A3BD]">CISA SSVC tiers and Probabilistic Expected Risk across the attack surface.</p>
      </header>

      <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Kpi label="KEV-listed findings" value={d.kev_findings} hint="CISA / ENISA exploited" icon={Flag} />
        <Kpi label="High EPSS (≥ 0.10)" value={d.high_epss_findings} icon={TrendingUp} />
        <Kpi label="Open leads" value={d.open_leads} hint="Uncorroborated, never scored" icon={Crosshair} />
        <Kpi label="Assets" value={envTotal} hint={envItems.map((e) => `${e.environment} ${e.count}`).join(" · ")} icon={Globe} />
      </section>

      <section className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <div className="cyber-card rounded-2xl p-5 lg:col-span-5">
          <h2 className="text-sm font-semibold text-[#F8F7FF]">SSVC tier distribution</h2>
          <p className="mb-4 mt-0.5 text-[11px] text-[#A9A3BD]">Act · Attend · Track* · Track, plus human-closed findings</p>
          <TierDistribution counts={d.tier_distribution} />
        </div>
        <div className="cyber-card rounded-2xl p-5 lg:col-span-7">
          <h2 className="text-sm font-semibold text-[#F8F7FF]">Expected Risk trend</h2>
          <p className="mb-3 mt-0.5 text-[11px] text-[#A9A3BD]">Sum of open findings&apos; raw Expected Risk per completed run</p>
          <ExpectedRiskTrend points={trend} />
          <p className="mt-2 font-mono text-xs text-[#C4A5FF] tabular-nums">
            Latest total {last?.total_risk ?? "—"} · max {last?.max_risk ?? "—"}
          </p>
        </div>
      </section>

      <section className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <div className="cyber-card rounded-2xl p-5 lg:col-span-4">
          <h2 className="mb-4 text-sm font-semibold text-[#F8F7FF]">Environment classification</h2>
          <EnvBreakdownBars items={envItems} />
        </div>
        <div className="cyber-card rounded-2xl p-5 lg:col-span-4">
          <h2 className="mb-4 text-sm font-semibold text-[#F8F7FF]">Vendor advisories by criticality</h2>
          <ul className="grid grid-cols-4 gap-2 text-center">
            {Object.entries(d.vendor_advisories_by_criticality).map(([k, v]) => (
              <li key={k} className="rounded-xl border border-[#302344] bg-[#080810] p-2.5">
                <div className="font-mono text-lg font-semibold tabular-nums">{v}</div>
                <div className="text-[11px] capitalize text-[#A9A3BD]">{k}</div>
              </li>
            ))}
          </ul>
          <Link href="/vendors" className="mt-4 inline-block text-xs text-[#C4A5FF] hover:text-white">
            Open vendor advisories →
          </Link>
        </div>
        <div className="cyber-card rounded-2xl p-5 lg:col-span-4">
          <h2 className="mb-3 text-sm font-semibold text-[#F8F7FF]">Recent changes</h2>
          {d.recent_diffs.length === 0 ? (
            <p className="text-sm text-[#A9A3BD]">No structural changes against the previous run.</p>
          ) : (
            <ul className="space-y-1.5 text-xs">
              {d.recent_diffs.map((x, i) => (
                <li key={i} className="flex items-center gap-2">
                  <span className="rounded-md border border-[#302344] bg-[#080810] px-1.5 py-0.5 text-[10px] text-[#C4A5FF]">{x.change}</span>
                  <span className="text-[#A9A3BD]">{x.entity_type.replaceAll("_", " ")}</span>
                  <span className="truncate font-mono">{x.entity}</span>
                </li>
              ))}
            </ul>
          )}
          <Link href="/diffs" className="mt-4 inline-block text-xs text-[#C4A5FF] hover:text-white">
            Open snapshot diffs →
          </Link>
        </div>
      </section>
    </div>
  );
}

export default function ExecutivePage() {
  const state = useApi<Executive>("/dashboard/executive");
  return <DataState state={state}>{(d) => <Overview d={d} />}</DataState>;
}

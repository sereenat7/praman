"use client";

import { Sparkline, TierBars } from "@/components/Charts";
import { ErrorNote, PageTitle, StatCard } from "@/components/StatCard";
import type { Executive } from "@/lib/types";
import { useApi } from "@/lib/useApi";

export default function ExecutivePage() {
  const { data, error, loading } = useApi<Executive>("dashboard/executive");
  if (loading) return <p className="text-ink-2">Loading the executive overview…</p>;
  if (error || !data) return <ErrorNote message={error ?? "No data"} />;
  const trend = data.risk_trend.map((t) => Number(t.total_risk));
  const envTotal = Object.values(data.environments).reduce((a, b) => a + b, 0);
  return (
    <>
      <PageTitle title="Executive Overview" sub={`Latest ${data.run_status.toLowerCase()} run: ${data.run}`} />
      <div className="mb-6 grid grid-cols-2 gap-4 lg:grid-cols-4">
        <StatCard label="KEV-listed findings" value={data.kev_findings} hint="CISA / ENISA exploited" />
        <StatCard label="High EPSS (≥ 0.10)" value={data.high_epss_findings} />
        <StatCard label="Open leads" value={data.open_leads} hint="Uncorroborated, never scored" />
        <StatCard label="Assets by environment" value={envTotal} hint={Object.entries(data.environments).map(([k, v]) => `${k} ${v}`).join(" · ")} />
      </div>
      <div className="grid gap-6 lg:grid-cols-2">
        <section className="rounded border border-line bg-surface p-4">
          <h2 className="mb-3 font-semibold">SSVC tier distribution</h2>
          <TierBars counts={data.tier_distribution} />
        </section>
        <section className="rounded border border-line bg-surface p-4">
          <h2 className="mb-1 font-semibold">Expected Risk trend</h2>
          <p className="mb-3 text-xs text-ink-3">Sum of open findings&apos; raw Expected Risk per run</p>
          <Sparkline values={trend} label="Expected Risk trend across recent runs" />
          <p className="num mt-2 text-xs text-ink-2">
            Latest total {data.risk_trend.at(-1)?.total_risk ?? "—"} · max {data.risk_trend.at(-1)?.max_risk ?? "—"}
          </p>
        </section>
        <section className="rounded border border-line bg-surface p-4">
          <h2 className="mb-3 font-semibold">Vendor advisories by criticality</h2>
          <ul className="grid grid-cols-4 gap-2 text-center">
            {Object.entries(data.vendor_advisories_by_criticality).map(([k, v]) => (
              <li key={k} className="rounded bg-elevated p-2">
                <div className="num text-lg font-semibold">{v}</div>
                <div className="text-xs capitalize text-ink-2">{k}</div>
              </li>
            ))}
          </ul>
        </section>
        <section className="rounded border border-line bg-surface p-4">
          <h2 className="mb-3 font-semibold">Recent changes</h2>
          {data.recent_diffs.length === 0 ? (
            <p className="text-ink-2">No structural changes against the previous run.</p>
          ) : (
            <ul className="text-[13px]">
              {data.recent_diffs.map((d, i) => (
                <li key={i} className="border-b border-line py-1 last:border-0">
                  <span className="mr-2 rounded bg-elevated px-1.5 text-xs">{d.change}</span>
                  <span className="text-ink-2">{d.entity_type}</span> <span className="mono text-xs">{d.entity}</span>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>
    </>
  );
}

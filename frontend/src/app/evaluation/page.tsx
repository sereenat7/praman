"use client";

import { ReliabilityChart, type ReliabilityBin } from "@/components/charts/CyberCharts";
import { metricText, percent } from "@/lib/format";
import { useApi } from "@/lib/useApi";

function PageTitle({ title, sub }: { title: string; sub?: string }) {
  return (
    <header className="mb-4">
      <span className="inline-flex rounded-full border border-[#9B30FF]/40 bg-[#151323] px-3 py-1 text-[11px] font-medium text-[#C4A5FF]">Workstream G · offline, reproducible</span>
      <h1 className="mt-2.5 text-2xl font-semibold tracking-tight text-[#F8F7FF]">{title}</h1>
      {sub && <p className="mt-1 text-sm text-[#A9A3BD]">{sub}</p>}
    </header>
  );
}

function ErrorNote({ message }: { message: string }) {
  return <p role="alert" className="cyber-card rounded-2xl p-4 text-sm text-[#FDA4AF]">{message}</p>;
}

interface SystemReport {
  system: string;
  reported_findings: number;
  true_positives: number;
  false_positives: number;
  false_negatives: number;
  precision: string;
  recall: string;
  f1: string;
  duplicate_rate: string;
  evidence_coverage_pct: string;
  brier: string;
  ece: string;
  reliability: ReliabilityBin[];
  time_to_detect: {
    injected_changes: number;
    detected: number;
    detection_rate: string;
    median_hours: string;
    p90_hours: string;
  };
}

interface Report {
  dataset: { version: string; seed: number; sha256: string; split: string; clusters: number; actionable_clusters: number; labels: string };
  rules: { version: string; sha256: string };
  llm_mode: string;
  models: Record<string, string>;
  definitions: Record<string, string>;
  baseline: SystemReport;
  platform: SystemReport;
  comparison: { fp_reduction_pct: string };
  kev_guard: { actionable_kev_clusters: number; platform_missed: number; platform_below_attend: number; baseline_missed: number };
  environment: Record<"baseline" | "platform", { accuracy_all: string; accuracy_answered: string; abstain_share: string; per_class: { label: string; precision: string; recall: string }[] }>;
}

function Row({ label, base, plat, better }: { label: string; base: string; plat: string; better?: "higher" | "lower" }) {
  const b = Number(base);
  const p = Number(plat);
  const win = better && Number.isFinite(b) && Number.isFinite(p) && b !== p ? ((better === "higher") === (p > b) ? "platform" : "baseline") : null;
  return (
    <tr className="border-b border-[#302344]/60 last:border-0">
      <th scope="row" className="py-2 pr-4 text-left font-normal text-[#A9A3BD]">{label}</th>
      <td className="num py-2 pr-4 text-right">{base}{win === "baseline" && <span className="sr-only"> (better)</span>}</td>
      <td className="num py-2 text-right font-semibold" data-better={win === "platform"}>
        {plat}{win === "platform" && <span title="Better than the baseline" aria-label="better than the baseline"> ▲</span>}
      </td>
    </tr>
  );
}

export default function EvaluationPage() {
  const state = useApi<Report>("/evaluation/latest");
  if (state.loading) return <p className="text-[#A9A3BD]">Loading the benchmark…</p>;
  if (state.error || !state.data) {
    return (
      <>
        <PageTitle title="Evaluation Benchmark" />
        <ErrorNote message={state.error ?? "No evaluation has been run yet"} />
        <p className="mt-2 text-[#A9A3BD]">Run <code className="font-mono">python -m evaluation.run --persist</code> to create one.</p>
      </>
    );
  }
  const r = state.data;
  const b = r.baseline;
  const p = r.platform;
  return (
    <>
      <PageTitle
        title="Evaluation Benchmark"
        sub={`Dataset ${r.dataset.version} · seed ${r.dataset.seed} · ${r.dataset.split} split (${r.dataset.clusters} issues, ${r.dataset.actionable_clusters} truly actionable) · rules ${r.rules.version} · LLM mode ${r.llm_mode}`}
      />
      <p className="mb-4 cyber-card rounded-2xl p-3 text-xs text-[#A9A3BD]" data-testid="eval-caveat">
        {r.dataset.labels}. Both systems ran offline on the same labelled data; the platform&apos;s AI answers are recorded and replayed.
      </p>
      <div className="grid gap-4 lg:grid-cols-2">
        <section className="rounded border border-[#302344] cyber-card p-4">
          <h2 className="mb-2 font-semibold">Baseline vs platform</h2>
          <table className="w-full text-[13px]">
            <thead>
              <tr className="text-[#A9A3BD]"><th /><th scope="col" className="pb-2 text-right font-medium">Baseline (CVSS ≥ 7)</th><th scope="col" className="pb-2 text-right font-medium">Platform (SSVC)</th></tr>
            </thead>
            <tbody>
              <Row label="Precision" base={metricText(b.precision)} plat={metricText(p.precision)} better="higher" />
              <Row label="Recall" base={metricText(b.recall)} plat={metricText(p.recall)} better="higher" />
              <Row label="F1" base={metricText(b.f1)} plat={metricText(p.f1)} better="higher" />
              <Row label="Duplicate rate" base={metricText(b.duplicate_rate)} plat={metricText(p.duplicate_rate)} better="lower" />
              <Row label="Evidence coverage" base={percent(b.evidence_coverage_pct)} plat={percent(p.evidence_coverage_pct)} better="higher" />
              <Row label="Brier score" base={metricText(b.brier)} plat={metricText(p.brier)} better="lower" />
              <Row label="Calibration error (ECE)" base={metricText(b.ece)} plat={metricText(p.ece)} better="lower" />
              <Row label="False positives" base={String(b.false_positives)} plat={String(p.false_positives)} better="lower" />
              <Row label="Missed actionable" base={String(b.false_negatives)} plat={String(p.false_negatives)} better="lower" />
            </tbody>
          </table>
          <p className="num mt-3 text-[13px]">
            False-positive reduction: <strong>{percent(r.comparison.fp_reduction_pct)}</strong>
          </p>
        </section>
        <section className="rounded border border-[#302344] cyber-card p-4">
          <h2 className="mb-2 font-semibold">Time to detect</h2>
          <table className="w-full text-[13px]">
            <tbody>
              <Row label="Changes reported / injected" base={`${b.time_to_detect.detected} / ${b.time_to_detect.injected_changes}`} plat={`${p.time_to_detect.detected} / ${p.time_to_detect.injected_changes}`} />
              <Row label="Median hours" base={b.time_to_detect.median_hours} plat={p.time_to_detect.median_hours} />
              <Row label="P90 hours" base={b.time_to_detect.p90_hours} plat={p.time_to_detect.p90_hours} />
            </tbody>
          </table>
          <h3 className="mb-1 mt-4 font-medium">KEV guard</h3>
          <p className="text-[13px]" data-testid="kev-guard">
            Platform missed <strong className="num">{r.kev_guard.platform_missed}</strong> of{" "}
            <span className="num">{r.kev_guard.actionable_kev_clusters}</span> actionable KEV findings (must be 0).{" "}
            <span className="text-[#A9A3BD]">Baseline missed {r.kev_guard.baseline_missed}; platform ranked {r.kev_guard.platform_below_attend} below Attend.</span>
          </p>
        </section>
        <section className="rounded border border-[#302344] cyber-card p-4">
          <h2 className="mb-2 font-semibold">Confidence calibration</h2>
          <div className="flex flex-wrap gap-6">
            <div><h3 className="mb-1 text-xs text-[#A9A3BD]">Baseline</h3><ReliabilityChart bins={b.reliability} title="Baseline reliability diagram" /></div>
            <div><h3 className="mb-1 text-xs text-[#A9A3BD]">Platform</h3><ReliabilityChart bins={p.reliability} title="Platform reliability diagram" /></div>
          </div>
        </section>
        <section className="rounded border border-[#302344] cyber-card p-4">
          <h2 className="mb-2 font-semibold">Environment classification</h2>
          <table className="w-full text-[13px]">
            <tbody>
              <Row label="Accuracy (abstain = wrong)" base={metricText(r.environment.baseline.accuracy_all)} plat={metricText(r.environment.platform.accuracy_all)} better="higher" />
              <Row label="Accuracy when answered" base={metricText(r.environment.baseline.accuracy_answered)} plat={metricText(r.environment.platform.accuracy_answered)} better="higher" />
              <Row label="Abstained as Unclassified" base={metricText(r.environment.baseline.abstain_share)} plat={metricText(r.environment.platform.abstain_share)} />
            </tbody>
          </table>
        </section>
      </div>
      <details className="mt-4 text-xs text-[#A9A3BD]">
        <summary className="cursor-pointer">How the numbers are defined</summary>
        <ul className="mt-2 list-disc pl-5">
          {Object.entries(r.definitions).map(([k, v]) => <li key={k}><strong>{k.replaceAll("_", " ")}:</strong> {v}</li>)}
          {Object.entries(r.models).map(([k, v]) => <li key={k}><strong>{k.replaceAll("_", " ")}:</strong> {v}</li>)}
        </ul>
        <p className="font-font-mono mt-2 break-all">dataset sha256 {r.dataset.sha256} · rules sha256 {r.rules.sha256}</p>
      </details>
    </>
  );
}

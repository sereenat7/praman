import { render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import EvaluationPage from "@/app/(app)/evaluation/page";

const system = (name: string, over: Record<string, unknown> = {}) => ({
  system: name,
  reported_findings: 10,
  true_positives: 4,
  false_positives: 6,
  false_negatives: 2,
  precision: "0.4000",
  recall: "0.6667",
  f1: "0.5000",
  duplicate_rate: "0.3000",
  evidence_coverage_pct: "60.0000",
  brier: "0.3000",
  ece: "0.2500",
  reliability: [{ range: "0.9000-1.0000", count: 3, mean_confidence: "0.9500", accuracy: "0.6667" }],
  time_to_detect: { injected_changes: 4, detected: 2, detection_rate: "0.5000", median_hours: "50.0000", p90_hours: "70.0000" },
  ...over,
});

const REPORT = {
  dataset: { version: "eval-1.0.0", seed: 20261220, sha256: "d".repeat(64), split: "test", clusters: 71, actionable_clusters: 19, labels: "ground truth is a stated expert rule, not analyst judgement" },
  rules: { version: "1.0.0", sha256: "r".repeat(64) },
  llm_mode: "replay",
  models: {},
  definitions: { precision_recall: "cluster level" },
  baseline: system("baseline"),
  platform: system("platform", { precision: "0.5000", duplicate_rate: "0.0000", evidence_coverage_pct: "80.0000" }),
  comparison: { fp_reduction_pct: "n/a" },
  kev_guard: { actionable_kev_clusters: 2, platform_missed: 0, platform_below_attend: 1, baseline_missed: 1 },
  environment: {
    baseline: { accuracy_all: "0.8000", accuracy_answered: "0.8000", abstain_share: "0.0000", per_class: [] },
    platform: { accuracy_all: "0.8000", accuracy_answered: "0.8571", abstain_share: "0.0667", per_class: [] },
  },
};

afterEach(() => vi.unstubAllGlobals());

describe("Evaluation Benchmark view", () => {
  it("shows both systems side by side with dataset version, seed, rules version and LLM mode", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(REPORT), { status: 200 })));
    render(<EvaluationPage />);
    expect(await screen.findByText(/Dataset eval-1.0.0 · seed 20261220/)).toBeInTheDocument();
    expect(screen.getByText(/rules 1.0.0 · LLM mode replay/)).toBeInTheDocument();
    for (const metric of ["Precision", "Recall", "F1", "Duplicate rate", "Evidence coverage", "Brier score", "Calibration error (ECE)"]) {
      expect(screen.getByText(metric)).toBeInTheDocument();
    }
    expect(screen.getByText("Median hours")).toBeInTheDocument();
  });

  it("keeps an undefined metric as n/a and states the KEV guard", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(REPORT), { status: 200 })));
    render(<EvaluationPage />);
    await screen.findByText("Baseline vs platform");
    expect(screen.getByText("n/a")).toBeInTheDocument();
    expect(screen.getByTestId("kev-guard")).toHaveTextContent("Platform missed 0 of 2");
  });

  it("discloses that the labels are a stated rule, not analyst judgement", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(REPORT), { status: 200 })));
    render(<EvaluationPage />);
    expect(await screen.findByTestId("eval-caveat")).toHaveTextContent("not analyst judgement");
  });

  it("explains how to create a report when none exists", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ detail: "no evaluation has been run yet" }), { status: 404 })));
    render(<EvaluationPage />);
    expect(await screen.findByRole("alert")).toHaveTextContent("no evaluation has been run yet");
    expect(screen.getByText(/evaluation.run --persist/)).toBeInTheDocument();
  });
});

# Evaluation Harness: Rule-Based Baseline vs. Platform

> **Covers:** PRD T8 (Workstream G), AC-13. Calibrates the **[JUDGEMENT]** constants of [`Risk Scoring.md`](Risk%20Scoring.md) §9.

## 1. Purpose

The harness shows, with numbers anyone can reproduce, how much the platform improves on what a conventional scanner pipeline would report:
- the platform: SSVC tier + CVSS-BE × EPSS Expected Risk, hybrid AI environment classifier, deduplication and applicability;
- the baseline: raw CVSS + regex environment rules.

The same labelled data runs through both systems.

## 2. Labelled simulation dataset

- **Generated, not hand-edited.** A seeded generator writes the dataset under `sim/` and has a `--check` mode, like the WAF log generator. The dataset version and seed are recorded with every result.
- **Contents:**
  - **Candidate findings** (CVE, malicious package, misconfiguration, vendor advisory, shadow API), each emitted by one or more sources so that duplicates exist on purpose.
  - **Ground truth per issue:** `actionable` (applicable on this component, reachable in context, and not fixed by a backport or a VEX statement), `duplicate_cluster`, and the KEV flag.
  - **Ground truth per asset:** environment label, chosen so that some hostnames mislead (e.g. a `dev-` name serving production traffic, or a neutral name that is UAT).
  - **Injected changes:** new subdomain, new CVE, new malicious package, new vendor advisory, new lead, each with the simulated snapshot at which it appears.
- **Splits:** `tune` and `test`, fixed by the seed. Only `tune` may be used to choose τ, the hop limit or the non-CVE mapping; `test` produces the reported numbers.

## 3. Systems under test

| | Rule-Based Baseline | Platform |
|---|---|---|
| Actionable | CVSS base ≥ 7.0 | SSVC tier `Act` or `Attend` (`Track*` reported as a sensitivity variant) |
| Ordering | CVSS base descending | Tier, then raw Expected Risk |
| Environment | Hostname regex (`dev`, `uat`, `qa`, `test`, `sandbox`, `stg` tokens → class; otherwise Prod) | Hybrid classifier (Snorkel → GLiClass/SetFit → Private-VPC LLM) |
| Duplicates | None removed (one finding per source observation) | Deterministic dedup (`Architecture.md` §3.3) |
| Applicability | Not considered | VEX (human-accepted in the dataset) + LLM applicability factor |
| Evidence | Whatever the source emitted | Evidence ledger with confidence |

**LLM mode:** by default the harness replays recorded Private-VPC LLM responses, so it is deterministic and needs no GPU. Against a live `LLM_BASE_URL` (colleague environment) the mode is recorded in the report. No public LLM is ever called.

## 4. Metrics

| Metric | Definition |
|---|---|
| Precision | `TP / (TP + FP)`, where a reported actionable finding is a TP if its duplicate cluster is ground-truth actionable |
| Recall | `TP / (TP + FN)` over ground-truth actionable clusters |
| F1 | `2PR / (P + R)` |
| FP reduction % | `(FP_baseline − FP_platform) / FP_baseline × 100` |
| Duplicate Rate | `(reported findings − distinct clusters reported) / reported findings` |
| Evidence Coverage % | share of reported findings with ≥ 1 raw evidence artifact **and** a confidence value |
| Confidence Calibration | Brier score and Expected Calibration Error (10 equal-width bins **[JUDGEMENT]**) of reported confidence against ground-truth correctness, plus reliability-diagram data |
| Freshness / Time-to-Detect | for each injected change, the number of snapshots and the simulated elapsed time from injection to first report (median and p90); plus the median age of the newest evidence per finding |
| KEV guard | count of KEV-listed actionable clusters the system missed. **Must be 0 for the platform** (`Testing And Verification.md` §2) |

Environment classification is also reported separately (per-class precision/recall and the share of assets abstained as `Unclassified`).

## 5. Report

Each evaluation run persists:
- dataset version and seed, split, rules version and hash, model versions, LLM mode;
- every metric for both systems, confusion matrices, calibration bins and time-to-detect samples.

The latest report is served by `GET /api/v1/evaluation/latest` and rendered in the **Evaluation Benchmark** view (`Design.md`). Reports contain human-readable names only.

## 6. Tests

- Each metric against hand-computed fixtures, including edge cases: zero FP baseline (FP reduction undefined → reported as `n/a`, never divided by zero), empty bins in ECE, no injected changes.
- Same seed + same versions → byte-identical report.
- The `test` split is never read by the tuning step.


## 7. As built (Phase 7)

Code: `sim/scripts/generate_eval_dataset.py` (seeded, `--check`), `sim/eval/dataset.json`, `backend/evaluation/` (`metrics.py` pure, `systems.py`, `run.py`), table `evaluation_runs`. Run `make eval` (or `python -m evaluation.run --split test --out report.json [--persist]`).

- **Ground truth is a stated rule, not analyst judgement.** `actionable = applicable and not VEX-closed and reachable and (Prod or KEV or malicious package)`, computed from latent variables the generator draws. The report says so in its header and the UI repeats it. The benchmark measures how each system recovers that rule from observable data; it is not evidence of accuracy on a real bank.
- **Precision, recall and F1 are cluster level:** a reported cluster is a TP if its ground truth is actionable; FP and FN follow. The baseline emits one finding per source observation, so its duplicates raise its Duplicate Rate rather than its TP count.
- **Platform = the real pipeline:** `vuln.dedup`, the hybrid environment classifier (real Snorkel labeling functions; the zero-shot text tier replays answers recorded in the dataset), human-accepted VEX from the ground truth, the recorded LLM applicability factor, and `risk.scoring`. Actionable = tier Act or Attend; Track* is reported as a variant.
- **Platform confidence** = primary-evidence confidence x AI applicability; the baseline reports whatever its source emitted.
- **Time to detect:** a finding is detected at the snapshot where the system first reports it; the baseline has no asset diff or lead feed, so injected subdomains and leads count as missed for it.
- **KEV guard:** "missed" means absent from the system's findings (the platform value must be 0); `platform_below_attend` reports KEV findings ranked under Attend.
- **Isolation:** a test mutates every tune-split label and asserts the test report is byte-identical.

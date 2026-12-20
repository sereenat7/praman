"""Run the benchmark: ``python -m evaluation.run [--split test] [--out report.json] [--persist]``.

The report is canonical JSON (sorted keys, exact decimals as strings, ``n/a`` for undefined
metrics) so the same dataset, seed and rules produce a byte-identical report. It contains human-
readable names only.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from collections.abc import Sequence
from decimal import Decimal
from importlib.metadata import version as package_version
from pathlib import Path
from typing import Any

from evaluation import metrics
from evaluation.dataset import Cluster, Dataset, InjectedChange, Split, load_dataset
from evaluation.systems import (
    PlatformResult,
    ReportedFinding,
    baseline_environment,
    baseline_findings,
    run_platform,
)
from risk.rules import RiskRules, load_rules
from vuln.models import EnvironmentLabel

REPO = Path(__file__).resolve().parents[2]
DEFAULT_DATASET = REPO / "sim" / "eval" / "dataset.json"
DEFAULT_RULES = REPO / "infra" / "risk_rules.yml"
NA = "n/a"
CLUSTER_KINDS = {"cve", "malicious_package", "vendor_advisory", "finding"}


def _num(value: Decimal | None) -> str:
    return NA if value is None else format(metrics.q4(value), "f")


def _system_metrics(
    name: str,
    reported: Sequence[ReportedFinding],
    clusters: Sequence[Cluster],
    changes: Sequence[InjectedChange],
    dataset: Dataset,
    *,
    platform: bool,
) -> dict[str, Any]:
    actionable = {c.id for c in clusters if c.truth.actionable}
    reported_ids = {r.cluster_id for r in reported}
    tp = len(reported_ids & actionable)
    fp = len(reported_ids - actionable)
    fn = len(actionable - reported_ids)
    p, r = metrics.precision(tp, fp), metrics.recall(tp, fn)
    correct = {c.id: c.truth.actionable for c in clusters}
    pairs = [(rep.confidence, correct[rep.cluster_id]) for rep in reported]
    ece_value, bins = metrics.ece(pairs)
    hours: list[Decimal | None] = []
    snaps: list[int | None] = []
    stamps = {s.index: s.at for s in dataset.snapshots}
    for change in changes:
        detected: int | None = None
        if change.kind in CLUSTER_KINDS:
            hit = next((x for x in reported if x.cluster_id == change.ref), None)
            detected = hit.snapshot if hit else None
        elif platform:  # the platform diffs assets and collects leads on every scan
            detected = change.snapshot
        snaps.append(None if detected is None else detected - change.snapshot + 1)
        hours.append(
            None
            if detected is None
            else Decimal(
                str(round((stamps[detected] - change.injected_at).total_seconds() / 3600, 2))
            )
        )
    stats = metrics.detection_stats(hours, snaps)
    return {
        "system": name,
        "reported_findings": len(reported),
        "reported_clusters": len(reported_ids),
        "true_positives": tp,
        "false_positives": fp,
        "false_negatives": fn,
        "precision": _num(p),
        "recall": _num(r),
        "f1": _num(metrics.f1(p, r)),
        "duplicate_rate": _num(metrics.duplicate_rate([x.cluster_id for x in reported])),
        "evidence_coverage_pct": _num(
            metrics.evidence_coverage_pct([x.has_evidence for x in reported])
        ),
        "brier": _num(metrics.brier(pairs)),
        "ece": _num(ece_value),
        "reliability": [
            {
                "range": f"{metrics.q4(b.low)}-{metrics.q4(b.high)}",
                "count": b.count,
                "mean_confidence": _num(b.mean_confidence),
                "accuracy": _num(b.accuracy),
            }
            for b in bins
        ],
        "time_to_detect": {
            "injected_changes": stats.total,
            "detected": stats.detected,
            "detection_rate": _num(stats.detection_rate),
            "median_hours": _num(stats.median_hours),
            "p90_hours": _num(stats.p90_hours),
            "median_snapshots": _num(stats.median_snapshots),
            "p90_snapshots": _num(stats.p90_snapshots),
        },
    }


def _env_report(
    dataset: Dataset, split: Split, platform: PlatformResult
) -> dict[str, dict[str, Any]]:
    assets = dataset.split_assets(split)
    truth = {a.fqdn: a.true_environment for a in assets}
    base_pred: dict[str, str | None] = {a.fqdn: baseline_environment(a.fqdn) for a in assets}
    plat_pred: dict[str, str | None] = {}
    for a in assets:
        label = platform.environments[a.fqdn].label
        plat_pred[a.fqdn] = None if label is EnvironmentLabel.UNCLASSIFIED else label.value
    out: dict[str, dict[str, Any]] = {}
    for name, predicted in (("baseline", base_pred), ("platform", plat_pred)):
        stats = metrics.env_stats(truth, predicted)
        out[name] = {
            "assets": stats.total,
            "accuracy_all": _num(stats.accuracy_all),
            "accuracy_answered": _num(stats.accuracy_answered),
            "abstain_share": _num(stats.abstain_share),
            "per_class": [
                {
                    "label": c.label,
                    "precision": _num(c.precision),
                    "recall": _num(c.recall),
                    "tp": c.tp,
                    "fp": c.fp,
                    "fn": c.fn,
                }
                for c in stats.per_class
            ],
        }
    return out


def evaluate(dataset: Dataset, rules: RiskRules, *, split: Split = "test") -> dict[str, Any]:
    clusters = dataset.split_clusters(split)
    changes = tuple(c for c in dataset.injected_changes if c.split == split)
    platform = run_platform(dataset, rules, clusters)
    base = baseline_findings(clusters)
    baseline_report = _system_metrics("baseline", base, clusters, changes, dataset, platform=False)
    platform_report = _system_metrics(
        "platform", platform.reported, clusters, changes, dataset, platform=True
    )
    variant = _system_metrics(
        "platform+Track*", platform.reported_with_track_star, clusters, changes, dataset,
        platform=True,
    )  # fmt: skip
    kev_actionable = {c.id for c in clusters if c.truth.actionable and c.truth.kev}
    base_ids = {r.cluster_id for r in base}
    plat_ids = {r.cluster_id for r in platform.reported}
    fp_reduction = metrics.fp_reduction_pct(
        int(baseline_report["false_positives"]), int(platform_report["false_positives"])
    )
    return {
        "dataset": {
            "version": dataset.version,
            "seed": dataset.seed,
            "sha256": dataset.sha256,
            "split": split,
            "clusters": len(clusters),
            "actionable_clusters": sum(1 for c in clusters if c.truth.actionable),
            "labels": dataset.labels,
        },
        "rules": {"version": rules.version, "sha256": rules.sha256, "ssvc_tree": rules.ssvc_tree},
        "llm_mode": dataset.llm_mode,
        "models": {
            "environment_label_model": f"snorkel {package_version('snorkel')}",
            "environment_text_tier": "gliclass (recorded answers replayed)",
            "applicability": "recorded LLM verdicts replayed (no model call)",
        },
        "definitions": {
            "precision_recall": "cluster level: a reported cluster is a TP if truly actionable",
            "baseline_actionable": "CVSS base >= 7.0, one finding per source observation",
            "platform_actionable": "SSVC tier Act or Attend; Track* reported as a variant",
            "platform_confidence": "primary evidence confidence x AI applicability",
            "time_to_detect": "the baseline has no asset diff or lead feed: those count as missed",
        },
        "baseline": baseline_report,
        "platform": platform_report,
        "platform_track_star_variant": variant,
        "comparison": {
            "fp_reduction_pct": _num(fp_reduction),
            "platform_duplicate_rate_before_scoring": _num(platform.duplicate_rate),
            "raw_observations": platform.raw_observations,
            "unique_findings": platform.unique_findings,
        },
        "kev_guard": {
            "actionable_kev_clusters": len(kev_actionable),
            "platform_missed": len(kev_actionable - platform.present),
            "platform_below_attend": len(kev_actionable - plat_ids),
            "baseline_missed": len(kev_actionable - base_ids),
            "note": "missed = absent from the system's findings; the platform value must be 0",
        },
        "environment": _env_report(dataset, split, platform),
    }


def canonical(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=1, sort_keys=True) + "\n"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Baseline vs platform evaluation")
    parser.add_argument("--dataset", type=Path, default=DEFAULT_DATASET)
    parser.add_argument("--rules", type=Path, default=DEFAULT_RULES)
    parser.add_argument("--split", choices=["tune", "test"], default="test")
    parser.add_argument("--out", type=Path, help="write the report here (default: stdout)")
    parser.add_argument("--persist", action="store_true", help="store the report in PostgreSQL")
    args = parser.parse_args(argv)
    report = evaluate(load_dataset(args.dataset), load_rules(args.rules), split=args.split)
    text = canonical(report)
    if args.out:
        args.out.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    if args.persist:
        from app.config import get_settings
        from db.evaluation_repo import persist_report

        run_id = asyncio.run(persist_report(get_settings().postgres_dsn, report, text))
        print(f"persisted evaluation run {run_id}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

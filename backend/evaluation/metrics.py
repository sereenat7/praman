"""Evaluation metrics (docs/Evaluation.md section 4). Pure and exact (Decimal).

Undefined ratios are ``None`` and render as ``n/a``: they are never divided by zero and never
turned into 0 or 1. Reported values are rounded half-even to four places.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from decimal import ROUND_HALF_EVEN, Decimal

ZERO = Decimal(0)
ONE = Decimal(1)
HUNDRED = Decimal(100)
_Q = Decimal("0.0001")


def q4(value: Decimal | None) -> Decimal | None:
    return None if value is None else value.quantize(_Q, rounding=ROUND_HALF_EVEN)


def ratio(numerator: int | Decimal, denominator: int | Decimal) -> Decimal | None:
    if denominator == 0:
        return None
    return Decimal(numerator) / Decimal(denominator)


def precision(tp: int, fp: int) -> Decimal | None:
    return ratio(tp, tp + fp)


def recall(tp: int, fn: int) -> Decimal | None:
    return ratio(tp, tp + fn)


def f1(p: Decimal | None, r: Decimal | None) -> Decimal | None:
    if p is None or r is None or p + r == 0:
        return None
    return 2 * p * r / (p + r)


def fp_reduction_pct(baseline_fp: int, platform_fp: int) -> Decimal | None:
    """``(FP_baseline - FP_platform) / FP_baseline x 100``; undefined when the baseline has none."""
    value = ratio(baseline_fp - platform_fp, baseline_fp)
    return None if value is None else value * HUNDRED


def duplicate_rate(reported_cluster_ids: Sequence[str]) -> Decimal | None:
    """``(reported findings - distinct clusters reported) / reported findings``."""
    total = len(reported_cluster_ids)
    return ratio(total - len(set(reported_cluster_ids)), total)


def evidence_coverage_pct(has_artifact_and_confidence: Sequence[bool]) -> Decimal | None:
    value = ratio(
        sum(1 for flag in has_artifact_and_confidence if flag), len(has_artifact_and_confidence)
    )
    return None if value is None else value * HUNDRED


def brier(pairs: Sequence[tuple[Decimal, bool]]) -> Decimal | None:
    """Mean squared error of reported confidence against correctness (1 correct, 0 not)."""
    if not pairs:
        return None
    total = sum(((conf - (ONE if ok else ZERO)) ** 2 for conf, ok in pairs), ZERO)
    return total / len(pairs)


@dataclass(frozen=True)
class ReliabilityBin:
    low: Decimal
    high: Decimal
    count: int
    mean_confidence: Decimal | None
    accuracy: Decimal | None


def ece(
    pairs: Sequence[tuple[Decimal, bool]], bins: int = 10
) -> tuple[Decimal | None, list[ReliabilityBin]]:
    """Expected Calibration Error over equal-width bins plus the reliability-diagram data."""
    width = ONE / bins
    members: list[list[tuple[Decimal, bool]]] = [[] for _ in range(bins)]
    for conf, ok in pairs:
        index = min(int(conf / width), bins - 1)
        members[index].append((conf, ok))
    result: list[ReliabilityBin] = []
    error = ZERO
    for index, group in enumerate(members):
        low, high = width * index, width * (index + 1)
        if not group:
            result.append(ReliabilityBin(low, high, 0, None, None))
            continue
        mean_conf = sum((c for c, _ in group), ZERO) / len(group)
        acc = Decimal(sum(1 for _, ok in group if ok)) / len(group)
        result.append(ReliabilityBin(low, high, len(group), mean_conf, acc))
        error += Decimal(len(group)) / len(pairs) * abs(acc - mean_conf)
    return (error if pairs else None), result


def percentile(values: Sequence[Decimal], q: int) -> Decimal | None:
    """Nearest-rank percentile (``q`` in 1..100); ``None`` for no data."""
    if not values:
        return None
    ordered = sorted(values)
    rank = -(-q * len(ordered) // 100)  # ceil(q * n / 100)
    return ordered[max(rank, 1) - 1]


def median(values: Sequence[Decimal]) -> Decimal | None:
    if not values:
        return None
    ordered = sorted(values)
    mid = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[mid]
    return (ordered[mid - 1] + ordered[mid]) / 2


@dataclass(frozen=True)
class DetectionStats:
    total: int
    detected: int
    detection_rate: Decimal | None
    median_hours: Decimal | None
    p90_hours: Decimal | None
    median_snapshots: Decimal | None
    p90_snapshots: Decimal | None


def detection_stats(
    hours: Sequence[Decimal | None], snapshots: Sequence[int | None]
) -> DetectionStats:
    """Time-to-detect over injected changes; changes that were never reported count as missed."""
    seen_hours = [h for h in hours if h is not None]
    seen_snaps = [Decimal(s) for s in snapshots if s is not None]
    return DetectionStats(
        total=len(hours),
        detected=len(seen_hours),
        detection_rate=ratio(len(seen_hours), len(hours)),
        median_hours=median(seen_hours),
        p90_hours=percentile(seen_hours, 90),
        median_snapshots=median(seen_snaps),
        p90_snapshots=percentile(seen_snaps, 90),
    )


@dataclass(frozen=True)
class ClassStats:
    label: str
    tp: int
    fp: int
    fn: int
    precision: Decimal | None
    recall: Decimal | None


@dataclass(frozen=True)
class EnvStats:
    per_class: tuple[ClassStats, ...]
    accuracy_all: Decimal | None
    """Abstentions count as wrong."""
    accuracy_answered: Decimal | None
    abstain_share: Decimal | None
    total: int


def env_stats(truth: Mapping[str, str], predicted: Mapping[str, str | None]) -> EnvStats:
    """Per-class precision/recall; ``None`` in ``predicted`` is an abstention (Unclassified)."""
    labels = sorted(set(truth.values()))
    per_class = []
    for label in labels:
        tp = sum(1 for k, t in truth.items() if t == label and predicted.get(k) == label)
        fp = sum(1 for k, t in truth.items() if t != label and predicted.get(k) == label)
        fn = sum(1 for k, t in truth.items() if t == label and predicted.get(k) != label)
        per_class.append(ClassStats(label, tp, fp, fn, precision(tp, fp), recall(tp, fn)))
    answered = [k for k in truth if predicted.get(k) is not None]
    correct = sum(1 for k in answered if predicted[k] == truth[k])
    return EnvStats(
        per_class=tuple(per_class),
        accuracy_all=ratio(correct, len(truth)),
        accuracy_answered=ratio(correct, len(answered)),
        abstain_share=ratio(len(truth) - len(answered), len(truth)),
        total=len(truth),
    )

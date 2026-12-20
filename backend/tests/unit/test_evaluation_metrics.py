"""Each metric against hand-computed fixtures, including the Evaluation.md section 6 edge cases."""

from decimal import Decimal

import pytest

from evaluation import metrics

D = Decimal


def test_precision_recall_f1_hand_computed() -> None:
    p, r = metrics.precision(tp=6, fp=2), metrics.recall(tp=6, fn=3)
    assert p == D("0.75")
    assert r == D(6) / D(9)
    assert metrics.f1(p, r) == 2 * p * r / (p + r)
    assert metrics.q4(metrics.f1(p, r)) == D("0.7059")


def test_undefined_ratios_are_none_not_zero_or_one() -> None:
    assert metrics.precision(0, 0) is None
    assert metrics.recall(0, 0) is None
    assert metrics.f1(None, D("0.5")) is None
    assert metrics.f1(D(0), D(0)) is None
    assert metrics.duplicate_rate([]) is None
    assert metrics.evidence_coverage_pct([]) is None
    assert metrics.brier([]) is None
    assert metrics.ece([])[0] is None


def test_false_positive_reduction_and_the_zero_baseline_case() -> None:
    assert metrics.fp_reduction_pct(10, 4) == D(60)
    assert metrics.fp_reduction_pct(10, 12) == D(-20)  # worse than the baseline is negative
    assert metrics.fp_reduction_pct(0, 0) is None  # never divided by zero
    assert metrics.fp_reduction_pct(0, 3) is None


def test_duplicate_rate() -> None:
    assert metrics.duplicate_rate(["a", "a", "b", "c", "c", "c"]) == D(3) / D(6)
    assert metrics.duplicate_rate(["a", "b"]) == D(0)


def test_evidence_coverage_percentage() -> None:
    assert metrics.evidence_coverage_pct([True, True, False, True]) == D(75)


def test_brier_score() -> None:
    pairs = [(D("0.9"), True), (D("0.8"), False), (D("0.3"), False)]
    assert metrics.brier(pairs) == (D("0.01") + D("0.64") + D("0.09")) / 3


def test_ece_and_reliability_bins_with_empty_bins() -> None:
    pairs = [(D("0.95"), True), (D("0.95"), True), (D("0.85"), False), (D("0.05"), False)]
    value, bins = metrics.ece(pairs)
    # bin [0.9,1.0]: 2 items, conf 0.95, acc 1  -> |1 - 0.95| x 2/4
    # bin [0.8,0.9): 1 item,  conf 0.85, acc 0  -> 0.85 x 1/4
    # bin [0.0,0.1): 1 item,  conf 0.05, acc 0  -> 0.05 x 1/4
    assert value == D("0.025") + D("0.2125") + D("0.0125")
    assert len(bins) == 10
    assert sum(b.count for b in bins) == 4
    assert bins[5].count == 0
    assert (bins[5].mean_confidence, bins[5].accuracy) == (None, None)
    assert metrics.ece([(D(1), True)])[1][9].count == 1  # confidence 1.0 lands in the last bin


def test_percentile_and_median() -> None:
    values = [D(x) for x in (5, 1, 4, 2, 3)]
    assert metrics.median(values) == D(3)
    assert metrics.median([D(1), D(2), D(3), D(4)]) == D("2.5")
    assert metrics.percentile([D(x) for x in range(1, 11)], 90) == D(9)  # nearest rank
    assert metrics.percentile(values, 90) == D(5)
    assert metrics.median([]) is None
    assert metrics.percentile([], 90) is None


def test_detection_stats_count_missed_changes() -> None:
    stats = metrics.detection_stats([D(10), D(30), None, D(20)], [1, 2, None, 1])
    assert (stats.total, stats.detected) == (4, 3)
    assert stats.detection_rate == D("0.75")
    assert stats.median_hours == D(20)
    assert stats.p90_hours == D(30)
    assert stats.median_snapshots == D(1)


def test_detection_stats_with_no_injected_changes() -> None:
    stats = metrics.detection_stats([], [])
    assert stats.total == 0
    assert stats.detection_rate is None
    assert stats.median_hours is None


def test_environment_per_class_metrics_and_abstention() -> None:
    truth = {"a": "Prod", "b": "Prod", "c": "Dev", "d": "Dev", "e": "UAT"}
    predicted = {"a": "Prod", "b": "Dev", "c": "Dev", "d": None, "e": "UAT"}
    stats = metrics.env_stats(truth, predicted)
    by = {c.label: c for c in stats.per_class}
    assert (by["Prod"].tp, by["Prod"].fp, by["Prod"].fn) == (1, 0, 1)
    assert (by["Dev"].tp, by["Dev"].fp, by["Dev"].fn) == (1, 1, 1)
    assert by["Prod"].precision == D(1)
    assert by["Prod"].recall == D("0.5")
    assert stats.abstain_share == D("0.2")
    assert stats.accuracy_all == D("0.6")
    assert stats.accuracy_answered == D("0.75")
    assert stats.total == 5


@pytest.mark.parametrize(
    ("value", "expected"), [(D("0.12345"), D("0.1234")), (D("0.12355"), D("0.1236"))]
)
def test_rounding_is_half_even_to_four_places(value: Decimal, expected: Decimal) -> None:
    assert metrics.q4(value) == expected

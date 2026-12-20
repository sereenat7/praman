"""AC-13: offline, deterministic, all eight metrics for both systems, split isolation."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any, cast

import pytest

from app.config import REPO_ROOT
from evaluation.dataset import Dataset, load_dataset
from evaluation.run import canonical, evaluate
from risk.rules import load_rules

DATASET = REPO_ROOT / "sim" / "eval" / "dataset.json"
GENERATOR = REPO_ROOT / "sim" / "scripts" / "generate_eval_dataset.py"
RULES = load_rules(REPO_ROOT / "infra" / "risk_rules.yml")


@pytest.fixture(scope="module")
def dataset() -> Dataset:
    return load_dataset(DATASET)


@pytest.fixture(scope="module")
def report(dataset: Dataset) -> dict[str, object]:
    return evaluate(dataset, RULES, split="test")


def test_committed_dataset_matches_the_seeded_generator() -> None:
    done = subprocess.run(  # noqa: S603 - fixed local script
        [sys.executable, str(GENERATOR), "--check"], capture_output=True, text=True, check=False
    )
    assert done.returncode == 0, done.stderr


def test_dataset_has_the_required_content(dataset: Dataset) -> None:
    assert dataset.llm_mode == "replay"
    assert {c.split for c in dataset.clusters} == {"tune", "test"}
    assert any(len(c.observations) > 1 for c in dataset.clusters)  # duplicates on purpose
    assert any(a.misleading_name for a in dataset.assets)
    assert {"subdomain", "cve", "lead"} <= {c.kind for c in dataset.injected_changes}
    assert any(c.truth.kev and c.truth.actionable for c in dataset.split_clusters("test"))
    assert any(c.truth.vex for c in dataset.clusters)


def test_cvss_table_in_the_generator_matches_the_reference_calculator() -> None:
    from cvss import CVSS3

    spec = importlib.util.spec_from_file_location("gen_eval", GENERATOR)
    assert spec
    assert spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    vectors = cast(list[tuple[str, str, object]], module.__dict__["VECTORS"])
    for vector, base, _weight in vectors:
        assert str(CVSS3(vector).base_score) == base, vector


METRICS = (
    "precision", "recall", "f1", "duplicate_rate", "evidence_coverage_pct", "brier", "ece",
    "time_to_detect",
)  # fmt: skip


def test_all_metrics_are_reported_for_both_systems(report: dict[str, object]) -> None:
    sections = cast(dict[str, dict[str, Any]], report)
    for system in ("baseline", "platform"):
        section = sections[system]
        for metric in METRICS:
            assert metric in section, (system, metric)
        assert len(section["reliability"]) == 10
    assert "fp_reduction_pct" in sections["comparison"]
    assert sections["environment"]["platform"]["per_class"]


def test_report_is_deterministic_byte_for_byte(dataset: Dataset) -> None:
    first = canonical(evaluate(dataset, RULES, split="test"))
    second = canonical(evaluate(dataset, RULES, split="test"))
    assert first == second


def test_platform_never_drops_a_kev_listed_actionable_finding(report: dict[str, object]) -> None:
    kev_guard = cast(dict[str, Any], report["kev_guard"])
    assert kev_guard["platform_missed"] == 0
    assert kev_guard["actionable_kev_clusters"] >= 1


def test_report_records_how_it_was_produced(report: dict[str, object]) -> None:
    dataset = cast(dict[str, Any], report["dataset"])
    assert report["llm_mode"] == "replay"
    assert dataset["split"] == "test"
    assert len(dataset["sha256"]) == 64
    assert cast(dict[str, Any], report["rules"])["sha256"] == RULES.sha256
    assert "not analyst judgement" in dataset["labels"]


def test_tune_split_labels_cannot_change_the_test_report(dataset: Dataset) -> None:
    """The test numbers never read tune ground truth (Evaluation.md section 2)."""
    raw = json.loads(DATASET.read_text())
    for cluster in raw["clusters"]:
        if cluster["split"] == "tune":
            cluster["truth"]["actionable"] = not cluster["truth"]["actionable"]
            cluster["truth"]["kev"] = not cluster["truth"]["kev"]
    for asset in raw["assets"]:
        if asset["split"] == "tune":
            asset["true_environment"] = "Sandbox"
    mutated = Dataset.model_validate({**raw, "sha256": dataset.sha256})
    assert canonical(evaluate(mutated, RULES, split="test")) == canonical(
        evaluate(dataset, RULES, split="test")
    )


def test_changing_the_seed_input_changes_the_dataset_not_the_code_path() -> None:
    spec = importlib.util.spec_from_file_location("gen_eval2", GENERATOR)
    assert spec
    assert spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    render = cast(Callable[[], str], module.__dict__["render"])
    first = render()
    module.__dict__["SEED"] = 1
    assert render() != first
    assert Path(GENERATOR).exists()

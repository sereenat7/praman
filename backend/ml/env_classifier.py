"""3-tier hybrid environment classifier (PRD T2.1, edge cases 1 and 3).

Tier 1: Snorkel ``LabelModel`` over the labeling functions in :mod:`ml.env_features`.
Tier 2: SetFit once promoted (>= ``SETFIT_MIN_LABELS_PER_CLASS`` human labels per
        class), otherwise GLiClass zero-shot (cold start).
Tier 3: Private-VPC LLM fallback.

A tier's answer is accepted only at confidence >= 0.75; otherwise the next tier
runs. If no tier reaches 0.75 the asset is ``Unclassified (Low Confidence)`` and
the best two guesses are kept (Risk Scoring.md uses them for "Prod membership").
Sparse DNS-only assets are never auto-accepted (PRD edge case 1).

The model backends sit behind small protocols so the routing is unit-testable
without downloading models; production backends load Snorkel, GLiClass, SetFit
and the LLM client.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field

from ml.env_features import LABELS, AssetFeatures, label_matrix
from ml.llm_client import LlmOutputError, LlmUnavailableError, PrivateLlmClient
from vuln.models import EnvironmentLabel

ACCEPT_THRESHOLD = 0.75
"""PRD T2.1 / edge case 1: below this the classifier abstains."""
SNORKEL_SEED = 123
SNORKEL_EPOCHS = 500

Tier = Literal["snorkel", "setfit", "gliclass", "llm", "abstain", "sparse_abstain"]


@dataclass(frozen=True)
class EnvResult:
    fqdn: str
    label: EnvironmentLabel
    confidence: float
    tier: Tier
    top2: tuple[tuple[str, float], ...]
    """Best two guesses with probabilities, kept even when unclassified."""
    votes: dict[str, str] = field(default_factory=dict)
    """Labeling-function name -> voted label (evidence for the drawer)."""
    justification: str | None = None
    model: str | None = None

    def details(self) -> dict[str, Any]:
        return {
            "top2": [{"label": label, "probability": round(p, 4)} for label, p in self.top2],
            "votes": self.votes,
            "justification": self.justification,
            "model": self.model,
            "threshold": ACCEPT_THRESHOLD,
        }


class LabelModelBackend(Protocol):
    def fit_predict_proba(self, matrix: list[list[int]]) -> list[list[float]]: ...


class TextClassifierBackend(Protocol):
    name: Literal["setfit", "gliclass"]

    def predict_proba(self, texts: list[str]) -> list[dict[str, float]]: ...


class SnorkelBackend:
    """Snorkel ``LabelModel`` fitted on the current run's label matrix."""

    def fit_predict_proba(self, matrix: list[list[int]]) -> list[list[float]]:
        if not matrix:
            return []
        if not any(v != -1 for row in matrix for v in row):
            return [[1.0 / len(LABELS)] * len(LABELS) for _ in matrix]
        import numpy as np
        from snorkel.labeling.model import LabelModel  # type: ignore[import-untyped]

        array = np.array(matrix, dtype=int)
        model = LabelModel(cardinality=len(LABELS), verbose=False)
        model.fit(L_train=array, n_epochs=SNORKEL_EPOCHS, seed=SNORKEL_SEED, progress_bar=False)
        probs = model.predict_proba(array)
        # Rows where every LF abstained carry no information: force a uniform distribution.
        uniform = [1.0 / len(LABELS)] * len(LABELS)
        return [
            uniform if all(v == -1 for v in row) else [float(p) for p in probs[i]]
            for i, row in enumerate(matrix)
        ]


class GliClassBackend:
    name: Literal["setfit", "gliclass"] = "gliclass"

    def __init__(self, model_name: str) -> None:
        from gliclass import GLiClassModel, ZeroShotClassificationPipeline  # type: ignore[import-untyped]
        from transformers import AutoTokenizer

        model = GLiClassModel.from_pretrained(model_name)
        tokenizer = AutoTokenizer.from_pretrained(model_name)
        self._pipeline = ZeroShotClassificationPipeline(
            model, tokenizer, classification_type="single-label", device="cpu", progress_bar=False
        )

    def predict_proba(self, texts: list[str]) -> list[dict[str, float]]:
        labels = [label.value for label in LABELS]
        results = self._pipeline(texts, labels, threshold=0.0)
        out: list[dict[str, float]] = []
        for predictions in results:
            scores = {str(p["label"]): float(p["score"]) for p in predictions}
            out.append({label: scores.get(label, 0.0) for label in labels})
        return out


class SetFitBackend:
    name: Literal["setfit", "gliclass"] = "setfit"

    def __init__(self, model_dir: Path) -> None:
        from setfit import SetFitModel  # type: ignore[import-untyped]

        self._model = SetFitModel.from_pretrained(str(model_dir), local_files_only=True)
        self._labels = [str(label) for label in (self._model.labels or [])]
        if not self._labels:
            raise ValueError(f"SetFit model at {model_dir} has no label names")

    def predict_proba(self, texts: list[str]) -> list[dict[str, float]]:
        probs = self._model.predict_proba(texts, as_numpy=True)
        return [{label: float(row[i]) for i, label in enumerate(self._labels)} for row in probs]


class LlmEnvVerdict(BaseModel):
    model_config = ConfigDict(extra="forbid")

    environment: Literal["Prod", "UAT", "QA", "Dev", "Test", "Sandbox"]
    confidence: float = Field(ge=0.0, le=1.0)
    justification: str = Field(min_length=10, max_length=1000)


LLM_SYSTEM = """You classify a bank's internet-facing or internal asset into exactly one
deployment environment: Prod, UAT, QA, Dev, Test or Sandbox. Use only the facts given.
Hostnames can mislead; weigh traffic, authentication and edge protection. Give a calibrated
confidence between 0 and 1. Return JSON only."""


def _top2(probs: dict[str, float]) -> tuple[tuple[str, float], ...]:
    ranked = sorted(probs.items(), key=lambda kv: (-kv[1], kv[0]))
    return tuple(ranked[:2])


def _llm_top2(
    label: str, confidence: float, others: dict[str, float]
) -> tuple[tuple[str, float], ...]:
    """The LLM's answer plus the best *different* label from the earlier tiers."""
    runner_up = next(((lab, p) for lab, p in _top2(others) if lab != label), None)
    return ((label, confidence), runner_up) if runner_up else ((label, confidence),)


def promotion_ready(label_counts: dict[str, int], minimum: int) -> bool:
    """SetFit replaces GLiClass once >= 2 classes are labelled and each labelled class has
    at least ``minimum`` human-verified examples (PRD edge case 3)."""
    present = {k: v for k, v in label_counts.items() if v > 0}
    return len(present) >= 2 and all(v >= minimum for v in present.values())


class HybridEnvironmentClassifier:
    def __init__(
        self,
        *,
        label_model: LabelModelBackend,
        text_model: TextClassifierBackend | None,
        llm: PrivateLlmClient | None,
    ) -> None:
        self._label_model = label_model
        self._text_model = text_model
        self._llm = llm

    async def classify(self, features: Sequence[AssetFeatures]) -> list[EnvResult]:
        from ml.env_features import LABELING_FUNCTIONS

        matrix = label_matrix(features)
        tier1 = self._label_model.fit_predict_proba(matrix)
        results: list[EnvResult | None] = [None] * len(features)
        pending: list[int] = []
        best: dict[int, dict[str, float]] = {}
        votes: dict[int, dict[str, str]] = {}
        for i, f in enumerate(features):
            votes[i] = {
                lf.__name__: LABELS[v].value
                for lf, v in zip(LABELING_FUNCTIONS, matrix[i], strict=True)
                if v != -1
            }
            probs = {LABELS[j].value: tier1[i][j] for j in range(len(LABELS))}
            best[i] = probs
            label, p = _top2(probs)[0]
            if f.sparse:
                results[i] = self._abstain(f, probs, votes[i], "sparse_abstain")
            elif votes[i] and p >= ACCEPT_THRESHOLD:
                results[i] = EnvResult(f.fqdn, EnvironmentLabel(label), p, "snorkel",
                                       _top2(probs), votes[i])  # fmt: skip
            else:
                pending.append(i)

        if pending and self._text_model is not None:
            tier2 = self._text_model.predict_proba([features[i].text() for i in pending])
            still: list[int] = []
            for i, probs in zip(pending, tier2, strict=True):
                label, p = _top2(probs)[0]
                if p >= ACCEPT_THRESHOLD:
                    results[i] = EnvResult(
                        features[i].fqdn,
                        EnvironmentLabel(label),
                        p,
                        self._text_model.name,
                        _top2(probs),
                        votes[i],
                    )
                else:
                    if p > _top2(best[i])[0][1]:
                        best[i] = probs
                    still.append(i)
            pending = still

        for i in pending:
            f = features[i]
            verdict = await self._ask_llm(f)
            if verdict is not None and verdict[0].confidence >= ACCEPT_THRESHOLD:
                v, model = verdict
                results[i] = EnvResult(
                    f.fqdn, EnvironmentLabel(v.environment), v.confidence, "llm",
                    _llm_top2(v.environment, v.confidence, best[i]),
                    votes[i], v.justification, model,
                )  # fmt: skip
            else:
                results[i] = self._abstain(f, best[i], votes[i], "abstain")
        return [r for r in results if r is not None]

    async def _ask_llm(self, f: AssetFeatures) -> tuple[LlmEnvVerdict, str] | None:
        if self._llm is None:
            return None
        try:
            result = await self._llm.structured(
                system=LLM_SYSTEM, user=f.text(), schema=LlmEnvVerdict, name="environment"
            )
        except (LlmUnavailableError, LlmOutputError):
            return None
        return result.value, result.model

    @staticmethod
    def _abstain(
        f: AssetFeatures, probs: dict[str, float], votes: dict[str, str], tier: Tier
    ) -> EnvResult:
        top = _top2(probs)
        return EnvResult(
            f.fqdn,
            EnvironmentLabel.UNCLASSIFIED,
            min(top[0][1], ACCEPT_THRESHOLD - 0.01) if top else 0.0,
            tier,
            top,
            votes,
        )

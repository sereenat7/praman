"""SetFit promotion for the environment classifier (PRD edge case 3).

Human-verified labels (``env_feedback``: the asset's feature text at labelling
time plus the analyst's label) train a SetFit model once every labelled class
has at least ``SETFIT_MIN_LABELS_PER_CLASS`` examples. The model is written to
``ML_MODEL_DIR/setfit-env/`` with a ``praman.json`` manifest; the classifier
uses it in place of GLiClass from the next run on.

Run::

    python -m ml.train_env          # trains only if promotion criteria are met
"""

from __future__ import annotations

import asyncio
import json
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import select

from app.config import Settings, get_settings
from ml.env_classifier import promotion_ready

MODEL_SUBDIR = "setfit-env"
MANIFEST = "praman.json"
TRAINING_SEED = 42


@dataclass(frozen=True)
class LabelledExample:
    text: str
    label: str


def model_dir(settings: Settings) -> Path:
    return settings.ml_model_dir / MODEL_SUBDIR


def promoted_model(settings: Settings) -> Path | None:
    """The SetFit model directory if a trained model with a manifest exists."""
    path = model_dir(settings)
    return path if (path / MANIFEST).is_file() else None


def train(
    examples: Sequence[LabelledExample], *, base_model: str, out_dir: Path
) -> dict[str, object]:
    from datasets import Dataset  # type: ignore[import-untyped]
    from setfit import SetFitModel, Trainer, TrainingArguments  # type: ignore[import-untyped]

    labels = sorted({e.label for e in examples})
    model = SetFitModel.from_pretrained(base_model, labels=labels)
    dataset = Dataset.from_dict(
        {"text": [e.text for e in examples], "label": [labels.index(e.label) for e in examples]}
    )
    args = TrainingArguments(num_epochs=1, batch_size=16, seed=TRAINING_SEED, report_to="none")
    Trainer(model=model, args=args, train_dataset=dataset).train()
    out_dir.mkdir(parents=True, exist_ok=True)
    model.save_pretrained(str(out_dir))
    manifest: dict[str, object] = {
        "labels": labels,
        "label_counts": dict(Counter(e.label for e in examples)),
        "base_model": base_model,
        "trained_at": datetime.now(UTC).isoformat(),
        "seed": TRAINING_SEED,
    }
    (out_dir / MANIFEST).write_text(json.dumps(manifest, indent=2, sort_keys=True))
    return manifest


async def _load_examples(settings: Settings) -> list[LabelledExample]:
    from db.models import EnvFeedback
    from db.session import create_engine, create_session_factory

    engine = create_engine(settings.postgres_dsn)
    factory = create_session_factory(engine)
    try:
        async with factory() as session:
            rows = (
                await session.execute(select(EnvFeedback.features, EnvFeedback.environment))
            ).all()
    finally:
        await engine.dispose()
    return [
        LabelledExample(text=json.dumps(features, sort_keys=True), label=str(environment))
        for features, environment in rows
    ]


def main() -> int:
    settings = get_settings()
    examples = asyncio.run(_load_examples(settings))
    counts = dict(Counter(e.label for e in examples))
    if not promotion_ready(counts, settings.setfit_min_labels_per_class):
        print(
            f"SetFit not promoted: label counts {counts}, need >= "
            f"{settings.setfit_min_labels_per_class} per labelled class and >= 2 classes"
        )
        return 1
    manifest = train(examples, base_model=settings.setfit_base_model, out_dir=model_dir(settings))
    print(json.dumps(manifest, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

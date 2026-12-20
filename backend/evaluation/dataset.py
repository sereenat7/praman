"""The labelled evaluation dataset (``sim/eval/dataset.json``) as typed models."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from decimal import Decimal
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class _Frozen(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


Split = Literal["tune", "test"]


class EvalObservation(_Frozen):
    source: str
    confidence: Decimal = Field(ge=0, le=1)
    has_evidence: bool


class Truth(_Frozen):
    actionable: bool
    kev: bool
    applicable: bool
    reachable: bool
    vex: str | None = None


class Cluster(_Frozen):
    id: str
    kind: str
    identifier: str
    asset: str
    cvss_vector: str
    cvss_base: Decimal = Field(ge=0, le=10)
    epss: Decimal = Field(ge=0, le=1)
    in_kev: bool
    recorded_ai_applicability: Decimal = Field(ge=0, le=1)
    observations: tuple[EvalObservation, ...] = Field(min_length=1)
    first_snapshot: int = Field(ge=0)
    truth: Truth
    split: Split


class EvalBia(_Frozen):
    mission_prevalence: Literal["Minimal", "Support", "Essential"]
    well_being: Literal["Minimal", "Material", "Irreversible"]
    cr: Literal["H", "M", "L"]
    ir: Literal["H", "M", "L"]
    ar: Literal["H", "M", "L"]


class EvalAsset(_Frozen):
    fqdn: str
    true_environment: str
    misleading_name: bool
    internet_facing: bool
    cmdb_environment: str | None
    page_titles: tuple[str, ...]
    env_headers: tuple[str, ...]
    has_http: bool
    requests: int
    authenticated_ratio: float
    edge_protected: bool
    recorded_text_model: dict[str, float]
    bia: EvalBia
    first_snapshot: int
    split: Split


class EvalTrustLink(_Frozen):
    src: str
    dst: str
    kind: str
    confidence: Decimal
    evidence: str


class InjectedChange(_Frozen):
    kind: str
    ref: str
    name: str
    snapshot: int
    injected_at: datetime
    split: Split


class SnapshotInfo(_Frozen):
    index: int
    at: datetime


class Dataset(_Frozen):
    version: str
    seed: int
    labels: str
    llm_mode: str
    snapshots: tuple[SnapshotInfo, ...]
    assets: tuple[EvalAsset, ...]
    trust_links: tuple[EvalTrustLink, ...]
    clusters: tuple[Cluster, ...]
    injected_changes: tuple[InjectedChange, ...]
    sha256: str = ""

    def split_clusters(self, split: Split) -> tuple[Cluster, ...]:
        return tuple(c for c in self.clusters if c.split == split)

    def split_assets(self, split: Split) -> tuple[EvalAsset, ...]:
        return tuple(a for a in self.assets if a.split == split)


def load_dataset(path: str | Path) -> Dataset:
    raw = Path(path).read_bytes()
    document = json.loads(raw)
    document["sha256"] = hashlib.sha256(raw).hexdigest()
    return Dataset.model_validate(document)

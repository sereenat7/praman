"""The two systems under test (docs/Evaluation.md section 3), run offline on the dataset.

* Baseline: raw CVSS >= 7.0 over every source observation (duplicates stay), hostname-regex
  environments, no applicability, whatever evidence the source emitted.
* Platform: the real pipeline code: deterministic dedup, the hybrid environment classifier
  (Snorkel labeling functions; the zero-shot text tier replays recorded answers), VEX, the
  recorded LLM applicability factor, and the SSVC + Expected Risk scorer.

The tune split may be used to choose constants; only the test split is reported.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Sequence
from dataclasses import dataclass
from decimal import Decimal
from typing import Literal

from evaluation.dataset import Cluster, Dataset, EvalAsset
from intel.models import Evidence
from ml.env_classifier import EnvResult, HybridEnvironmentClassifier, SnorkelBackend
from ml.env_features import AssetFeatures
from risk.bia import Bia, BiaAsset, TrustLink
from risk.rules import RiskRules
from risk.scoring import (
    FindingInput,
    ScoringContext,
    graph_from_links,
    is_prod,
    score_findings,
)
from risk.types import Tier
from vuln import dedup
from vuln.kev import KevCatalog
from vuln.models import Component, CvssInfo, FindingKind, KevStatus, Observation, Source

BASELINE_CVSS_THRESHOLD = Decimal("7.0")
_SPLIT = re.compile(r"[^a-z0-9]+")
_BASELINE_TOKENS = {
    "dev": "Dev",
    "uat": "UAT",
    "qa": "QA",
    "test": "Test",
    "sandbox": "Sandbox",
    "stg": "UAT",
}


@dataclass(frozen=True)
class ReportedFinding:
    cluster_id: str
    confidence: Decimal
    has_evidence: bool
    snapshot: int
    """The scan at which this system first reports the finding."""


def baseline_environment(fqdn: str) -> str:
    """Hostname regex: a ``dev``/``uat``/``qa``/``test``/``sandbox``/``stg`` token, else Prod."""
    for token in _SPLIT.split(fqdn.lower()):
        if token in _BASELINE_TOKENS:
            return _BASELINE_TOKENS[token]
    return "Prod"


def baseline_findings(clusters: Sequence[Cluster]) -> list[ReportedFinding]:
    return [
        ReportedFinding(c.id, o.confidence, o.has_evidence, c.first_snapshot)
        for c in clusters
        if c.cvss_base >= BASELINE_CVSS_THRESHOLD
        for o in c.observations
    ]


class ReplayTextModel:
    """The zero-shot text tier, replaying the answers recorded in the dataset."""

    name: Literal["setfit", "gliclass"] = "gliclass"

    def __init__(self, recorded: dict[str, dict[str, float]]) -> None:
        self._recorded = recorded

    def predict_proba(self, texts: list[str]) -> list[dict[str, float]]:
        out = []
        for text in texts:
            fqdn = text.splitlines()[0].removeprefix("hostname: ").strip()
            out.append(self._recorded[fqdn])
        return out


def _features(asset: EvalAsset) -> AssetFeatures:
    return AssetFeatures(
        fqdn=asset.fqdn,
        host_tokens=frozenset(t for t in _SPLIT.split(asset.fqdn.lower()) if t),
        cmdb_environment=asset.cmdb_environment,
        internet_facing=asset.internet_facing,
        has_http=asset.has_http,
        edge_protected=asset.edge_protected,
        page_titles=asset.page_titles,
        env_headers=asset.env_headers,
        requests=asset.requests,
        authenticated_ratio=asset.authenticated_ratio,
        sources=("eval",),
    )


def classify_environments(dataset: Dataset) -> dict[str, EnvResult]:
    classifier = HybridEnvironmentClassifier(
        label_model=SnorkelBackend(),
        text_model=ReplayTextModel({a.fqdn: a.recorded_text_model for a in dataset.assets}),
        llm=None,
    )
    results = asyncio.run(classifier.classify([_features(a) for a in dataset.assets]))
    return {r.fqdn: r for r in results}


def _observation(cluster: Cluster, index: int) -> Observation:
    obs = cluster.observations[index]
    kind = FindingKind(cluster.kind)
    component = (
        Component(
            name=f"pkg-{cluster.id}",
            version="1.0.0",
            purl=f"pkg:generic/pkg-{cluster.id}@1.0.0",
        )
        if kind in {FindingKind.CVE, FindingKind.MALICIOUS_PACKAGE}
        else None
    )
    cvss = (
        (CvssInfo(version="3.1", vector=cluster.cvss_vector, base_score=cluster.cvss_base,
                  source="eval"),)
        if cluster.cvss_vector
        else ()
    )  # fmt: skip
    return Observation(
        kind=kind,
        asset_fqdn=cluster.asset,
        component=component,
        identifier=cluster.identifier,
        source=Source(obs.source),
        confidence=float(obs.confidence),
        cvss=cvss,
        epss=cluster.epss,
        evidence=(Evidence(source=obs.source, kind="claim", value=cluster.id),),
        details={"cluster": cluster.id, "vendor": "eval-vendor"},
    )


@dataclass(frozen=True)
class PlatformResult:
    tiers: dict[str, Tier | None]
    """Cluster id -> tier (``None`` for a suppressed or resolved finding)."""
    reported: list[ReportedFinding]
    """Findings at Act/Attend, the platform's actionable set."""
    reported_with_track_star: list[ReportedFinding]
    present: set[str]
    """Every cluster the platform still shows (nothing is silently dropped)."""
    environments: dict[str, EnvResult]
    duplicate_rate: Decimal
    raw_observations: int
    unique_findings: int


def run_platform(dataset: Dataset, rules: RiskRules, clusters: Sequence[Cluster]) -> PlatformResult:
    envs = classify_environments(dataset)
    facing = {a.fqdn: a.internet_facing for a in dataset.assets}
    bia = Bia(
        version=dataset.version,
        assets=tuple(
            BiaAsset(fqdn=a.fqdn, **a.bia.model_dump()) for a in dataset.assets
        ),
        trust_links=tuple(
            TrustLink(src=lk.src, dst=lk.dst, kind=lk.kind, confidence=lk.confidence,
                      evidence=lk.evidence)
            for lk in dataset.trust_links
        ),
    )  # fmt: skip
    prod = frozenset(
        fqdn
        for fqdn, r in envs.items()
        if is_prod(
            r.label.value,
            Decimal(str(r.confidence)),
            [label for label, _ in r.top2],
            rules.prod_membership.low_confidence_floor,
        )
    )
    ctx = ScoringContext(
        rules=rules,
        bia=bia,
        graph=graph_from_links([a.fqdn for a in dataset.assets], bia.trust_links, facing),
        internet_facing=facing,
        prod_assets=prod,
    )
    kev = KevCatalog(
        entries={c.identifier.upper(): KevStatus(in_kev=True, sources=("cisa",))
                 for c in dataset.clusters if c.in_kev}
    )  # fmt: skip
    observations = [_observation(c, i) for c in clusters for i in range(len(c.observations))]
    result = dedup.deduplicate(observations, kev)
    by_id = {c.id: c for c in clusters}
    inputs: list[FindingInput] = []
    for finding in result.findings:
        cluster = by_id[str(finding.details["cluster"])]
        judged = cluster.kind == "CVE"
        inputs.append(
            FindingInput(
                ref=finding.dedup_key,
                kind=finding.kind.value,
                identifier=finding.identifier,
                asset=finding.asset_fqdn,
                in_kev=bool(finding.kev and finding.kev.in_kev),
                epss=finding.epss,
                cvss_vector=cluster.cvss_vector or None,
                cvss_base=cluster.cvss_base,
                ai_applicability=cluster.recorded_ai_applicability if judged else None,
                vex_state=cluster.truth.vex,
                vex_accepted=cluster.truth.vex is not None,
                confidence=Decimal(str(finding.primary_confidence)),
                details={"cluster": cluster.id},
            )
        )
    records = score_findings(ctx, inputs)
    cluster_of = {f.dedup_key: str(f.details["cluster"]) for f in result.findings}
    confidence_of = {f.dedup_key: Decimal(str(f.primary_confidence)) for f in result.findings}
    tiers: dict[str, Tier | None] = {}
    reported: list[ReportedFinding] = []
    star: list[ReportedFinding] = []
    for record in records:
        cid = cluster_of[record.finding_ref]
        cluster = by_id[cid]
        tiers[cid] = record.tier
        item = ReportedFinding(
            cid,
            confidence_of[record.finding_ref] * record.ai_applicability,
            any(o.has_evidence for o in cluster.observations),
            cluster.first_snapshot,
        )
        if record.tier in {Tier.ACT, Tier.ATTEND}:
            reported.append(item)
        if record.tier in {Tier.ACT, Tier.ATTEND, Tier.TRACK_STAR}:
            star.append(item)
    return PlatformResult(
        tiers=tiers,
        reported=sorted(reported, key=lambda r: r.cluster_id),
        reported_with_track_star=sorted(star, key=lambda r: r.cluster_id),
        present=set(tiers),
        environments=envs,
        duplicate_rate=result.duplicate_rate(),
        raw_observations=sum(result.raw.values()),
        unique_findings=sum(result.unique.values()),
    )

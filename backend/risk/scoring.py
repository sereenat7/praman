"""Score one finding: SSVC tier + Expected Risk, with every factor recorded.

Pure: the caller supplies the finding, the rules, the BIA and the graph. The LLM never
changes the tier; its applicability only discounts ``R`` and is stored beside the undiscounted
value. Only a human-accepted VEX statement removes a finding (Risk Scoring.md section 5).
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from risk.bia import EMPTY_BIA, Bia
from risk.cvss import cvss_be, decision_points
from risk.expected_risk import (
    ONE,
    ZERO,
    RiskFactors,
    expected_risk,
    probability,
    raw_display,
    roundup_int,
)
from risk.graph import AttackGraph, Edge
from risk.rules import RiskRules, mission_well_being, ssvc_tier
from risk.types import (
    TIER_RANK,
    Automatable,
    Exploitation,
    MissionWellBeing,
    Status,
    TechnicalImpact,
    Tier,
)

_MWI_ORDER = {MissionWellBeing.LOW: 0, MissionWellBeing.MEDIUM: 1, MissionWellBeing.HIGH: 2}


class _Frozen(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class FindingInput(_Frozen):
    """What scoring needs to know about one finding (a view of ``findings``)."""

    ref: str
    """Human-readable dedup key; never an internal id."""
    kind: str
    identifier: str
    asset: str | None = None
    in_kev: bool = False
    epss: Decimal | None = None
    cvss_vector: str | None = None
    cvss_base: Decimal | None = None
    ai_applicability: Decimal | None = None
    vex_state: str | None = None
    vex_accepted: bool = False
    """True only when an analyst accepted the VEX statement."""
    flags: tuple[str, ...] = ()
    confidence: Decimal = Decimal(1)
    details: dict[str, Any] = Field(default_factory=dict)
    corroborated_exploitation: bool = False
    """A corroborated threat report of exploitation. Uncorroborated leads never set this."""


class PathStep(_Frozen):
    src: str
    dst: str
    kind: str
    confidence: Decimal
    evidence: str


class ScoreRecord(_Frozen):
    """One append-only scoring result (Risk Scoring.md section 7)."""

    finding_ref: str
    kind: str
    identifier: str
    asset: str | None
    status: Status
    tier: Tier | None
    exploitation: Exploitation | None
    automatable: Automatable | None
    technical_impact: TechnicalImpact | None
    mission_well_being: MissionWellBeing | None
    decision_sources: dict[str, str]
    p_threat: Decimal
    exposure: Decimal
    ai_applicability: Decimal
    p_reach: Decimal
    cvss_be: Decimal
    b_blast: Decimal
    expected_risk: Decimal
    expected_risk_without_ai: Decimal
    shown_risk: int
    raw_display: str
    flags: tuple[str, ...]
    targets: tuple[str, ...]
    attack_path: tuple[PathStep, ...]
    rules_version: str
    rules_sha256: str
    bia_version: str
    in_kev: bool = False
    epss: Decimal | None = None


@dataclass(frozen=True)
class ScoringContext:
    rules: RiskRules
    bia: Bia = EMPTY_BIA
    graph: AttackGraph = field(default_factory=lambda: AttackGraph.build((), ()))
    internet_facing: Mapping[str, bool | None] = field(default_factory=dict)
    prod_assets: frozenset[str] = frozenset()

    @property
    def entries(self) -> dict[str, Decimal]:
        return {name: ONE for name, facing in self.internet_facing.items() if facing}


def is_prod(label: str, confidence: Decimal, top_two: Sequence[str], floor: Decimal) -> bool:
    """Prod when classified Prod, or low confidence with Prod among the top two labels."""
    if label == "Prod":
        return True
    return confidence < floor and "Prod" in tuple(top_two)[:2]


def graph_from_links(
    assets: Iterable[str],
    links: Iterable[Any],
    internet_facing: Mapping[str, bool | None],
) -> AttackGraph:
    """Trust links as graph edges. Each link's ``confidence`` is its edge probability."""
    edges = [
        Edge(
            src=link.src,
            dst=link.dst,
            p=link.confidence,
            kind=link.kind,
            evidence=link.evidence,
        )
        for link in links
    ]
    return AttackGraph.build(set(assets) | set(internet_facing), edges)


class _Scorer:
    def __init__(self, ctx: ScoringContext) -> None:
        self.ctx = ctx
        self._reach_cache: dict[str, dict[str, Decimal]] = {}
        self._exposure_cache: dict[str, Decimal] | None = None

    # -- graph helpers -----------------------------------------------------------------------
    def reach_from(self, asset: str) -> dict[str, Decimal]:
        cached = self._reach_cache.get(asset)
        if cached is None:
            ag = self.ctx.rules.attack_graph
            cached = self.ctx.graph.reach(
                {asset: ONE}, hop_limit=ag.hop_limit, exact_limit=ag.exact_inference_max_uncertain
            ).probabilities
            self._reach_cache[asset] = cached
        return cached

    def exposure(self, asset: str | None) -> tuple[Decimal, tuple[str, ...]]:
        if asset is None:
            return ONE, ("exposure_unknown",)
        facing = self.ctx.internet_facing.get(asset)
        if facing is None or asset not in self.ctx.graph.nodes:
            return ONE, ("exposure_unknown",)
        if facing:
            return ONE, ()
        if self._exposure_cache is None:
            ag = self.ctx.rules.attack_graph
            self._exposure_cache = self.ctx.graph.reach(
                self.ctx.entries,
                hop_limit=ag.hop_limit,
                exact_limit=ag.exact_inference_max_uncertain,
            ).probabilities
        return self._exposure_cache.get(asset, ZERO), ()

    def targets(self, asset: str | None) -> dict[str, Decimal]:
        """``T(f)``: the asset plus every asset it can reach with ``P_path >= tau``."""
        if asset is None:
            return {}
        tau = self.ctx.rules.attack_graph.reachability_tau
        reached = {t: p for t, p in self.reach_from(asset).items() if p >= tau and t != asset}
        return {asset: ONE, **dict(sorted(reached.items()))}

    # -- SSVC --------------------------------------------------------------------------------
    def mwi(
        self, targets: Mapping[str, Decimal], asset: str | None
    ) -> tuple[MissionWellBeing, tuple[str, ...]]:
        flags: list[str] = []
        names = list(targets) or ([asset] if asset else [])
        levels: list[MissionWellBeing] = []
        for name in names:
            record = self.ctx.bia.asset(name)
            if record is None:
                flags.append("bia_missing")
                levels.append(MissionWellBeing.HIGH)
            else:
                levels.append(mission_well_being(record.mission_prevalence, record.well_being))
        if not levels:
            return MissionWellBeing.HIGH, ("bia_missing",)
        return max(levels, key=_MWI_ORDER.__getitem__), tuple(dict.fromkeys(flags))

    def blast(
        self, asset: str | None, targets: Mapping[str, Decimal]
    ) -> tuple[Decimal, tuple[str, ...]]:
        prod = self.ctx.prod_assets
        if not prod:
            return ONE, ("prod_inventory_empty",)
        if asset is None:
            return ONE, ("asset_unmapped",)
        hit = {t for t in targets if t in prod}
        value = Decimal(len(hit)) / Decimal(len(prod))
        return value, (() if hit else ("no_prod_reach",))

    # -- one finding -------------------------------------------------------------------------
    def score(self, finding: FindingInput) -> ScoreRecord:
        rules = self.ctx.rules
        if finding.kind.upper().startswith("LEAD") or "LEAD_UNCORROBORATED" in finding.flags:
            raise ValueError("leads are never scored until an analyst corroborates them")
        flags: list[str] = list(finding.flags)
        sources: dict[str, str] = {}
        asset = finding.asset
        targets = self.targets(asset)

        if finding.kind in rules.not_scored:
            return self._unscored(finding, targets, "policy finding: routed to legal/OSPO")

        # P_threat, exploitation, automatable, technical impact, CVSS-BE
        if finding.kind == "CVE":
            if finding.in_kev:
                p_threat, sources["p_threat"] = ONE, "kev"
            elif finding.epss is not None:
                p_threat, sources["p_threat"] = probability(finding.epss, "EPSS"), "epss"
            else:
                p_threat, sources["p_threat"] = ONE, "default"
                flags.append("epss_missing")
            if (
                finding.in_kev
                or "exploited_in_advisory" in flags
                or finding.corroborated_exploitation
            ):
                exploitation, sources["exploitation"] = Exploitation.ACTIVE, "kev-or-advisory"
            elif finding.details.get("exploit_references") or "public_poc" in flags:
                exploitation, sources["exploitation"] = Exploitation.PUBLIC_POC, "exploit-reference"
            else:
                exploitation, sources["exploitation"] = Exploitation.NONE, "no-exploit-evidence"
            automatable, technical, dp_flags = decision_points(finding.cvss_vector)
            flags.extend(dp_flags)
            sources["automatable"] = sources["technical_impact"] = "cvss-vector"
            asset_bia = self.ctx.bia.asset(asset) if asset else None
            be = cvss_be(
                finding.cvss_vector,
                finding.cvss_base,
                asset_bia.requirements if asset_bia else None,
            )
            flags.extend(be.flags)
            cvss_value = be.score
        else:
            rule = rules.non_cve_rule(finding.kind, finding.identifier)
            if rule is None:
                raise ValueError(f"no scoring rule for finding kind {finding.kind!r}")
            p_threat = (
                probability(finding.confidence, "confidence")
                if rule.p_threat == "confidence"
                else Decimal(rule.p_threat)
            )
            exploitation = rule.exploitation
            if finding.corroborated_exploitation:
                exploitation = Exploitation.ACTIVE
            automatable, technical = rule.automatable, rule.technical_impact
            cvss_value = rule.cvss_proxy
            advisory_cvss = finding.details.get("cvss")
            if finding.kind == "VENDOR_ADVISORY" and advisory_cvss is not None:
                try:
                    cvss_value = Decimal(str(advisory_cvss))
                except InvalidOperation:
                    flags.append("advisory_cvss_invalid")
            sources.update(
                p_threat="rules",
                exploitation="rules",
                automatable="rules",
                technical_impact="rules",
            )

        exposure, exposure_flags = self.exposure(asset)
        flags.extend(exposure_flags)
        mwi, mwi_flags = self.mwi(targets, asset)
        flags.extend(mwi_flags)
        b_blast, blast_flags = self.blast(asset, targets)
        flags.extend(blast_flags)

        ai = (
            probability(finding.ai_applicability, "applicability")
            if finding.ai_applicability is not None
            else ONE
        )
        vex_accepted = finding.vex_accepted and finding.vex_state in {"not_affected", "fixed"}
        factors = RiskFactors(
            p_threat=p_threat,
            exposure=exposure,
            ai_applicability=ai,
            cvss_be=cvss_value,
            b_blast=b_blast,
            vex_not_affected=vex_accepted,
        )
        r = expected_risk(factors)
        r_without_ai = expected_risk(factors, with_ai=False)
        if ai < ONE and not vex_accepted:
            flags.append("ai_discounted")

        tier: Tier | None = ssvc_tier(rules, exploitation, automatable, technical, mwi)
        status = Status.OPEN
        if vex_accepted:
            status = Status.SUPPRESSED if finding.vex_state == "not_affected" else Status.RESOLVED
            tier = None
        elif b_blast == ZERO:
            flags.append("no_prod_reach")

        return ScoreRecord(
            finding_ref=finding.ref,
            kind=finding.kind,
            identifier=finding.identifier,
            asset=asset,
            status=status,
            tier=tier,
            exploitation=exploitation,
            automatable=automatable,
            technical_impact=technical,
            mission_well_being=mwi,
            decision_sources=sources,
            p_threat=p_threat,
            exposure=exposure,
            ai_applicability=ai,
            p_reach=ZERO if vex_accepted else exposure * ai,
            cvss_be=cvss_value,
            b_blast=b_blast,
            expected_risk=r,
            expected_risk_without_ai=r_without_ai,
            shown_risk=roundup_int(r),
            raw_display=raw_display(r),
            flags=tuple(dict.fromkeys(flags)),
            targets=tuple(targets),
            attack_path=self._path(asset, targets),
            rules_version=rules.version,
            rules_sha256=rules.sha256,
            bia_version=self.ctx.bia.version,
            in_kev=finding.in_kev,
            epss=finding.epss,
        )

    def _path(self, asset: str | None, targets: Mapping[str, Decimal]) -> tuple[PathStep, ...]:
        if asset is None or len(targets) <= 1:
            return ()
        hop = self.ctx.rules.attack_graph.hop_limit
        target = max((t for t in targets if t != asset), key=lambda t: (targets[t], t))
        return tuple(
            PathStep(src=e.src, dst=e.dst, kind=e.kind, confidence=e.p, evidence=e.evidence)
            for e in self.ctx.graph.best_path(asset, target, hop_limit=hop)
        )

    def _unscored(
        self, finding: FindingInput, targets: Mapping[str, Decimal], reason: str
    ) -> ScoreRecord:
        rules = self.ctx.rules
        return ScoreRecord(
            finding_ref=finding.ref,
            kind=finding.kind,
            identifier=finding.identifier,
            asset=finding.asset,
            status=Status.OPEN,
            tier=None,
            exploitation=None,
            automatable=None,
            technical_impact=None,
            mission_well_being=None,
            decision_sources={"not_scored": reason},
            p_threat=ZERO,
            exposure=ZERO,
            ai_applicability=ONE,
            p_reach=ZERO,
            cvss_be=ZERO,
            b_blast=ZERO,
            expected_risk=ZERO,
            expected_risk_without_ai=ZERO,
            shown_risk=0,
            raw_display=raw_display(ZERO),
            flags=("not_scored",),
            targets=tuple(targets),
            attack_path=(),
            rules_version=rules.version,
            rules_sha256=rules.sha256,
            bia_version=self.ctx.bia.version,
        )


def score_findings(ctx: ScoringContext, findings: Iterable[FindingInput]) -> list[ScoreRecord]:
    """Score every finding. The result is sorted by :func:`sort_key`; input order is irrelevant."""
    scorer = _Scorer(ctx)
    records = [scorer.score(f) for f in sorted(findings, key=lambda f: f.ref)]
    return sorted(records, key=sort_key)


def sort_key(record: ScoreRecord) -> tuple[int, int, Decimal, int, Decimal, str]:
    """Tier, then raw R descending, then KEV, then EPSS; Suppressed/Resolved/unscored last."""
    closed = 0 if record.status is Status.OPEN and record.tier is not None else 1
    rank = TIER_RANK[record.tier] if record.tier is not None else len(TIER_RANK)
    return (
        closed,
        rank,
        -record.expected_risk,
        0 if record.in_kev else 1,
        -(record.epss or ZERO),
        record.finding_ref,
    )


def tier_distribution(records: Iterable[ScoreRecord]) -> dict[str, int]:
    counts = {tier.value: 0 for tier in Tier} | {
        Status.SUPPRESSED.value: 0,
        Status.RESOLVED.value: 0,
    }
    for record in records:
        if record.status is not Status.OPEN:
            counts[record.status.value] += 1
        elif record.tier is not None:
            counts[record.tier.value] += 1
    return counts

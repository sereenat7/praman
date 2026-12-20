"""The versioned, hashed risk rules file (``RISK_RULES_PATH``).

Every score record stores :attr:`RiskRules.version` and :attr:`RiskRules.sha256`, so a
score is reproducible from the exact rules that produced it.
"""

from __future__ import annotations

import hashlib
import itertools
from decimal import Decimal
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from risk.types import Automatable, Exploitation, MissionWellBeing, TechnicalImpact, Tier


class RulesError(ValueError):
    """The rules file is missing, malformed or incomplete."""


class _Frozen(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class NonCveRule(_Frozen):
    p_threat: str
    """A decimal string, or ``confidence`` to use the finding's own confidence."""
    exploitation: Exploitation
    automatable: Automatable
    technical_impact: TechnicalImpact
    cvss_proxy: Decimal = Field(ge=0, le=10)

    @field_validator("p_threat")
    @classmethod
    def _p_threat(cls, value: str) -> str:
        if value != "confidence":
            number = Decimal(value)
            if not Decimal(0) <= number <= Decimal(1):
                raise ValueError("p_threat must be within [0, 1]")
        return value


class AttackGraphRules(_Frozen):
    hop_limit: int = Field(ge=1, le=12)
    reachability_tau: Decimal = Field(ge=0, le=1)
    exact_inference_max_uncertain: int = Field(ge=0, le=20)


class ProdMembership(_Frozen):
    low_confidence_floor: Decimal = Field(ge=0, le=1)


class Trend(_Frozen):
    raw_r_change: Decimal = Field(ge=0)


class RiskRules(_Frozen):
    version: str = Field(min_length=1)
    sha256: str
    ssvc_tree: str
    ssvc_table: dict[tuple[Exploitation, Automatable, TechnicalImpact], tuple[Tier, Tier, Tier]]
    attack_graph: AttackGraphRules
    prod_membership: ProdMembership
    trend: Trend
    non_cve: dict[str, dict[str, NonCveRule]]
    not_scored: frozenset[str]

    @model_validator(mode="after")
    def _complete(self) -> RiskRules:
        expected = set(itertools.product(Exploitation, Automatable, TechnicalImpact))
        if set(self.ssvc_table) != expected:
            raise ValueError("the SSVC table must define all 12 rows (36 cells)")
        return self

    def non_cve_rule(self, kind: str, identifier: str) -> NonCveRule | None:
        rules = self.non_cve.get(kind)
        if rules is None:
            return None
        return rules.get(identifier) or rules.get("default")


def parse_rules(text: str) -> RiskRules:
    """Parse and validate rules text. Raises :class:`RulesError` on any problem."""
    try:
        raw: Any = yaml.safe_load(text)
        table: dict[tuple[Exploitation, Automatable, TechnicalImpact], tuple[Tier, Tier, Tier]] = {}
        for row in raw["ssvc"]["table"]:
            if len(row) != 6:
                raise ValueError(f"SSVC row must have 6 columns: {row!r}")
            key = (Exploitation(row[0]), Automatable(row[1]), TechnicalImpact(row[2]))
            if key in table:
                raise ValueError(f"duplicate SSVC row {key!r}")
            table[key] = (Tier(row[3]), Tier(row[4]), Tier(row[5]))
        non_cve = {
            kind: {name: NonCveRule.model_validate(rule) for name, rule in rules.items()}
            for kind, rules in raw["non_cve"].items()
            if kind != "not_scored"
        }
        return RiskRules(
            version=str(raw["version"]),
            sha256=hashlib.sha256(text.encode("utf-8")).hexdigest(),
            ssvc_tree=str(raw["ssvc"]["tree"]),
            ssvc_table=table,
            attack_graph=AttackGraphRules.model_validate(raw["attack_graph"]),
            prod_membership=ProdMembership.model_validate(raw["prod_membership"]),
            trend=Trend.model_validate(raw["trend"]),
            non_cve=non_cve,
            not_scored=frozenset(raw["non_cve"].get("not_scored", [])),
        )
    except (KeyError, TypeError, ValueError, yaml.YAMLError) as exc:
        raise RulesError(f"invalid risk rules: {exc}") from exc


def load_rules(path: str | Path) -> RiskRules:
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise RulesError(f"cannot read risk rules {path}: {exc}") from exc
    return parse_rules(text)


def mission_well_being(prevalence: str | None, well_being: str | None) -> MissionWellBeing:
    """CISA rule: High if Essential or Irreversible; Low if both Minimal; otherwise Medium."""
    if prevalence == "Essential" or well_being == "Irreversible":
        return MissionWellBeing.HIGH
    if prevalence == "Minimal" and well_being == "Minimal":
        return MissionWellBeing.LOW
    if prevalence not in {"Minimal", "Support", "Essential"} or well_being not in {
        "Minimal",
        "Material",
        "Irreversible",
    }:
        raise ValueError(f"unknown mission/well-being values: {prevalence!r}, {well_being!r}")
    return MissionWellBeing.MEDIUM


_MWI_COLUMN = {MissionWellBeing.LOW: 0, MissionWellBeing.MEDIUM: 1, MissionWellBeing.HIGH: 2}


def ssvc_tier(
    rules: RiskRules,
    exploitation: Exploitation,
    automatable: Automatable,
    technical_impact: TechnicalImpact,
    mwi: MissionWellBeing,
) -> Tier:
    return rules.ssvc_table[(exploitation, automatable, technical_impact)][_MWI_COLUMN[mwi]]

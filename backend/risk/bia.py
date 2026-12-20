"""Business impact analysis (BIA) and trust-link feed: the bank-supplied scoring inputs.

``Mission Prevalence`` and ``Public Well-Being Impact`` set SSVC's Mission & Well-Being;
``CR/IR/AR`` set the CVSS Environmental Security Requirements; trust links are the
dependency evidence behind attack-graph edges (shared credentials, SSO, shared database...).
"""

from __future__ import annotations

import json
from decimal import Decimal
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from adapters.base import normalise_hostname
from risk.expected_risk import probability

Requirement = Literal["H", "M", "L"]


class _Frozen(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class BiaAsset(_Frozen):
    fqdn: str
    mission_prevalence: Literal["Minimal", "Support", "Essential"]
    well_being: Literal["Minimal", "Material", "Irreversible"]
    cr: Requirement
    ir: Requirement
    ar: Requirement

    @field_validator("fqdn")
    @classmethod
    def _fqdn(cls, value: str) -> str:
        return normalise_hostname(value)

    @property
    def requirements(self) -> dict[str, str]:
        return {"CR": self.cr, "IR": self.ir, "AR": self.ar}


class TrustLink(_Frozen):
    """The attacker on ``src`` can reach ``dst`` because of ``kind``, with ``confidence``."""

    src: str
    dst: str
    kind: str = Field(min_length=1)
    confidence: Decimal
    evidence: str = Field(min_length=1)

    @field_validator("src", "dst")
    @classmethod
    def _fqdn(cls, value: str) -> str:
        return normalise_hostname(value)

    @field_validator("confidence")
    @classmethod
    def _confidence(cls, value: Decimal) -> Decimal:
        return probability(value, "trust-link confidence")


class Bia(_Frozen):
    version: str = Field(min_length=1)
    assets: tuple[BiaAsset, ...] = ()
    trust_links: tuple[TrustLink, ...] = ()

    def asset(self, fqdn: str) -> BiaAsset | None:
        wanted = normalise_hostname(fqdn)
        return next((a for a in self.assets if a.fqdn == wanted), None)


EMPTY_BIA = Bia(version="none")


def parse_bia(text: str) -> Bia:
    """Parse a BIA document. ``confidence`` values are read as exact decimals."""
    return Bia.model_validate(json.loads(text, parse_float=Decimal))

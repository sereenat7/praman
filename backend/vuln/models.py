"""Phase 4 DTOs: one :class:`Observation` per source report, one :class:`Finding` per issue.

Every observation carries evidence and a confidence in ``0.00-1.00`` and only
human-readable names (FQDNs, purls, CVE/MAL/rule identifiers). Exact numbers
(EPSS, CVSS, LLM applicability) are :class:`~decimal.Decimal` so that nothing in
the scoring path passes through binary floating point (Risk Scoring.md §7).
"""

from __future__ import annotations

from datetime import date
from decimal import Decimal
from enum import StrEnum
from typing import Any

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator

from adapters.base import normalise_hostname
from intel.models import Evidence


class _Frozen(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class FindingKind(StrEnum):
    CVE = "CVE"
    MALICIOUS_PACKAGE = "MALICIOUS_PACKAGE"
    GUARDDOG_HEURISTIC = "GUARDDOG_HEURISTIC"
    LICENSE_VIOLATION = "LICENSE_VIOLATION"
    IAC_MISCONFIG = "IAC_MISCONFIG"
    MISCONFIG = "MISCONFIG"
    VENDOR_ADVISORY = "VENDOR_ADVISORY"
    SHADOW_API = "SHADOW_API"


class Source(StrEnum):
    """Producers of observations, in the fixed dedup precedence order (Architecture §3.3)."""

    SBOM = "sbom"
    HOST_INVENTORY = "host_inventory"
    TRIVY = "trivy"
    DEPENDENCY_TRACK = "dependency-track"
    OSSF_MALICIOUS = "ossf-malicious-packages"
    GUARDDOG = "guarddog"
    NUCLEI = "nuclei"
    RUNTIME = "runtime"
    FINGERPRINT = "fingerprint"
    ARCHIVE = "archive"


SOURCE_PRECEDENCE: tuple[Source, ...] = tuple(Source)
"""Tie-break order when two observations have the same confidence (earlier wins)."""


class Component(_Frozen):
    """A software component, identified by purl when one is known."""

    name: str = Field(min_length=1)
    version: str | None = None
    purl: str | None = None
    """Canonical purl (no qualifiers or subpath); see :func:`vuln.purl.canonical`."""
    ecosystem: str | None = None
    """OSV ecosystem name (``npm``, ``PyPI``, ``Maven``, ``crates.io``, ``Go``, ...)."""
    licenses: tuple[str, ...] = ()
    """SPDX license ids or expressions as declared in the SBOM."""

    @property
    def label(self) -> str:
        return self.purl or (f"{self.name}@{self.version}" if self.version else self.name)


class CvssInfo(_Frozen):
    version: str = Field(pattern=r"^(2\.0|3\.0|3\.1|4\.0)$")
    vector: str | None = None
    base_score: Decimal | None = Field(default=None, ge=0, le=10)
    source: str
    """Who scored it: ``nvd``, ``ghsa``, ``redhat``, the CNA, ..."""


class KevStatus(_Frozen):
    in_kev: bool
    sources: tuple[str, ...] = ()
    """``cisa`` and/or ``enisa``."""
    date_added: date | None = None
    known_ransomware_use: bool | None = None


class VexDraft(_Frozen):
    """A VEX statement proposed by praman. It changes nothing until an analyst accepts it."""

    state: str = Field(pattern=r"^(not_affected|fixed|affected|under_investigation)$")
    justification: str
    detail: str
    proposed_by: str


class Observation(_Frozen):
    """One source's report of one issue on one asset (or IaC file)."""

    kind: FindingKind
    asset_fqdn: str | None = None
    location: str | None = None
    """IaC / container file path, for findings not tied to a host."""
    component: Component | None = None
    identifier: str = Field(min_length=1)
    """CVE id, MAL id, GuardDog rule, policy name, check id, advisory id."""
    title: str = ""
    source: Source
    confidence: float = Field(ge=0.0, le=1.0)
    severity: str | None = None
    cvss: tuple[CvssInfo, ...] = ()
    epss: Decimal | None = Field(default=None, ge=0, le=1)
    epss_percentile: Decimal | None = Field(default=None, ge=0, le=1)
    aliases: tuple[str, ...] = ()
    fixed_versions: tuple[str, ...] = ()
    flags: tuple[str, ...] = ()
    vex_draft: VexDraft | None = None
    evidence: tuple[Evidence, ...] = Field(min_length=1)
    details: dict[str, Any] = Field(default_factory=dict)
    observed_at: AwareDatetime | None = None

    @field_validator("asset_fqdn")
    @classmethod
    def _host(cls, value: str | None) -> str | None:
        return None if value is None else normalise_hostname(value)

    @field_validator("identifier")
    @classmethod
    def _identifier(cls, value: str) -> str:
        return value.strip()


class Finding(_Frozen):
    """One issue after deterministic deduplication of its observations."""

    kind: FindingKind
    dedup_key: str
    asset_fqdn: str | None
    location: str | None
    component: Component | None
    identifier: str
    title: str
    primary_source: Source
    primary_confidence: float = Field(ge=0.0, le=1.0)
    sources: tuple[Source, ...]
    duplicate_count: int = Field(ge=0)
    """Observations merged into this finding beyond the first."""
    severity: str | None
    cvss: tuple[CvssInfo, ...]
    epss: Decimal | None
    epss_percentile: Decimal | None
    kev: KevStatus | None
    aliases: tuple[str, ...]
    fixed_versions: tuple[str, ...]
    recommended_version: str | None
    flags: tuple[str, ...]
    vex_draft: VexDraft | None
    evidence: tuple[Evidence, ...]
    """Primary evidence first, then every other observation's evidence."""
    details: dict[str, Any]


class EnvironmentLabel(StrEnum):
    PROD = "Prod"
    UAT = "UAT"
    QA = "QA"
    DEV = "Dev"
    TEST = "Test"
    SANDBOX = "Sandbox"
    UNCLASSIFIED = "Unclassified (Low Confidence)"


CLASSIFIABLE: tuple[EnvironmentLabel, ...] = tuple(
    e for e in EnvironmentLabel if e is not EnvironmentLabel.UNCLASSIFIED
)

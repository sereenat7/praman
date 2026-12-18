"""Deterministic deduplication of observations into findings (Workstream F, Architecture §3.3).

* **Key** per kind, from normalised parts (lower-cased host, canonical purl,
  upper-cased CVE/MAL identifiers).
* **Primary** observation: highest confidence; ties broken by the fixed source
  precedence (:data:`vuln.models.SOURCE_PRECEDENCE`), then by source name, then
  by the evidence text. Input order never changes the result.
* Every other observation's evidence is kept as secondary evidence.
* ``duplicate_rate = (raw observations - unique findings) / raw observations``.

PostgreSQL enforces the same key with a unique ``(run_id, dedup_key)`` index.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from decimal import ROUND_HALF_EVEN, Decimal
from typing import Any

from intel.models import Evidence
from vuln.kev import KevCatalog
from vuln.models import (
    SOURCE_PRECEDENCE,
    Component,
    CvssInfo,
    Finding,
    FindingKind,
    Observation,
)
from vuln.remediation import recommend


def _component_key(component: Component | None) -> str:
    if component is None:
        return "-"
    if component.purl:
        return component.purl.lower()
    return f"{component.name}@{component.version or ''}".lower()


def dedup_key(obs: Observation) -> str:
    host = obs.asset_fqdn or ""
    ident = obs.identifier
    match obs.kind:
        case FindingKind.CVE | FindingKind.MALICIOUS_PACKAGE:
            parts = [host, _component_key(obs.component), ident.upper()]
        case FindingKind.GUARDDOG_HEURISTIC | FindingKind.LICENSE_VIOLATION:
            parts = [host, _component_key(obs.component), ident]
        case FindingKind.IAC_MISCONFIG | FindingKind.MISCONFIG:
            parts = [host or (obs.location or ""), ident.upper()]
        case FindingKind.VENDOR_ADVISORY:
            parts = [str(obs.details.get("vendor", "")).lower(), ident.upper()]
        case FindingKind.SHADOW_API:
            parts = [host, ident]
    return "|".join([obs.kind.value, *parts])


def _rank(obs: Observation) -> tuple[float, int, str, str]:
    return (
        -obs.confidence,
        SOURCE_PRECEDENCE.index(obs.source),
        obs.source.value,
        "\x1f".join(e.value for e in obs.evidence),
    )


def _union_sorted(values: Iterable[str]) -> tuple[str, ...]:
    return tuple(sorted(set(values)))


def _merge(key: str, group: Sequence[Observation], kev: KevCatalog | None) -> Finding:
    ordered = sorted(group, key=_rank)
    primary = ordered[0]
    evidence: list[Evidence] = []
    for obs in ordered:
        for item in obs.evidence:
            if item not in evidence:
                evidence.append(item)
    cvss: list[CvssInfo] = []
    for obs in ordered:
        for score in obs.cvss:
            if score not in cvss:
                cvss.append(score)
    details: dict[str, Any] = {}
    for obs in reversed(ordered):  # primary's values win
        details.update(obs.details)
    details["by_source"] = {obs.source.value: obs.details for obs in reversed(ordered)}
    licenses = _union_sorted(lic for o in ordered if o.component for lic in o.component.licenses)
    component = primary.component
    if component is not None and licenses != component.licenses:
        component = component.model_copy(update={"licenses": licenses})
    aliases = _union_sorted(a for o in ordered for a in o.aliases)
    fixed = _union_sorted(v for o in ordered for v in o.fixed_versions)
    kev_status = None
    if primary.kind is FindingKind.CVE and kev is not None:
        kev_status = kev.lookup([primary.identifier, *aliases])
    return Finding(
        kind=primary.kind,
        dedup_key=key,
        asset_fqdn=primary.asset_fqdn,
        location=primary.location,
        component=component,
        identifier=primary.identifier,
        title=next((o.title for o in ordered if o.title), primary.identifier),
        primary_source=primary.source,
        primary_confidence=primary.confidence,
        sources=tuple(dict.fromkeys(o.source for o in ordered)),
        duplicate_count=len(ordered) - 1,
        severity=next((o.severity for o in ordered if o.severity), None),
        cvss=tuple(cvss),
        epss=next((o.epss for o in ordered if o.epss is not None), None),
        epss_percentile=next(
            (o.epss_percentile for o in ordered if o.epss_percentile is not None), None
        ),
        kev=kev_status,
        aliases=aliases,
        fixed_versions=fixed,
        recommended_version=recommend(component, ordered),
        flags=_union_sorted(f for o in ordered for f in o.flags),
        vex_draft=next((o.vex_draft for o in ordered if o.vex_draft is not None), None),
        evidence=tuple(evidence),
        details=details,
    )


@dataclass
class DedupResult:
    findings: list[Finding] = field(default_factory=list)
    raw: dict[str, int] = field(default_factory=dict)
    unique: dict[str, int] = field(default_factory=dict)

    def duplicate_rate(self, kind: str | None = None) -> Decimal:
        raw = sum(self.raw.values()) if kind is None else self.raw.get(kind, 0)
        unique = sum(self.unique.values()) if kind is None else self.unique.get(kind, 0)
        if raw == 0:
            return Decimal(0)
        return (Decimal(raw - unique) / Decimal(raw)).quantize(
            Decimal("0.0001"), rounding=ROUND_HALF_EVEN
        )

    def summary(self) -> dict[str, Any]:
        return {
            "raw_observations": sum(self.raw.values()),
            "unique_findings": sum(self.unique.values()),
            "duplicate_rate": str(self.duplicate_rate()),
            "by_kind": {
                k: {
                    "raw": self.raw[k],
                    "unique": self.unique.get(k, 0),
                    "duplicate_rate": str(self.duplicate_rate(k)),
                }
                for k in sorted(self.raw)
            },
        }


def deduplicate(observations: Iterable[Observation], kev: KevCatalog | None = None) -> DedupResult:
    groups: dict[str, list[Observation]] = defaultdict(list)
    result = DedupResult()
    for obs in observations:
        groups[dedup_key(obs)].append(obs)
        result.raw[obs.kind.value] = result.raw.get(obs.kind.value, 0) + 1
    for key in sorted(groups):
        finding = _merge(key, groups[key], kev)
        result.findings.append(finding)
        result.unique[finding.kind.value] = result.unique.get(finding.kind.value, 0) + 1
    return result

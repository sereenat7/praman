"""OSSF malicious-packages (OSV format) matching (Workstream C).

Repository layout (github.com/ossf/malicious-packages)::

    osv/malicious/<ecosystem dir>/<package name>/MAL-YYYY-NNNN.json

Only records whose id starts with ``MAL-`` are used. A match means the exact
installed version is listed, a range covers it, or the record covers every
version (``introduced: "0"`` with no upper bound).

Confidence [JUDGEMENT]: listed version or all-versions record 1.00; matched by a
version range 0.98 (0.90 when the ecosystem has no exact version ordering, with
flag ``version_range_approx``).
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from intel.models import Evidence
from vuln.models import FindingKind, Observation, Source
from vuln.purl import normalise_name
from vuln.sbom import AssetComponent
from vuln.versions import osv_affects

# OSV ecosystem -> directory under osv/malicious [MEASURED: repository layout]
ECOSYSTEM_DIRS: dict[str, str] = {
    "npm": "npm",
    "PyPI": "pypi",
    "crates.io": "crates.io",
    "Go": "go",
    "Maven": "maven",
    "NuGet": "nuget",
    "Packagist": "packagist",
    "RubyGems": "rubygems",
}


@dataclass(frozen=True)
class MaliciousRecord:
    id: str
    summary: str
    ecosystem: str
    name: str
    affected: Mapping[str, Any]
    source_url: str | None
    modified: str | None


def parse_record(document: Mapping[str, Any]) -> list[MaliciousRecord]:
    rid = str(document.get("id", ""))
    if not rid.startswith("MAL-"):
        return []
    out: list[MaliciousRecord] = []
    for affected in document.get("affected") or []:
        package = affected.get("package") or {}
        ecosystem = str(package.get("ecosystem", ""))
        name = str(package.get("name", ""))
        if not ecosystem or not name:
            continue
        db = affected.get("database_specific") or {}
        out.append(
            MaliciousRecord(
                id=rid,
                summary=str(document.get("summary") or document.get("details") or rid),
                ecosystem=ecosystem,
                name=normalise_name(ecosystem, name),
                affected=affected,
                source_url=str(db["source"]) if db.get("source") else None,
                modified=str(document.get("modified")) if document.get("modified") else None,
            )
        )
    return out


class MaliciousIndex:
    def __init__(self, records: Iterable[MaliciousRecord]) -> None:
        self._by_package: dict[tuple[str, str], list[MaliciousRecord]] = {}
        for record in records:
            self._by_package.setdefault((record.ecosystem, record.name), []).append(record)

    def __len__(self) -> int:
        return sum(len(v) for v in self._by_package.values())

    def candidates(self, ecosystem: str, name: str) -> list[MaliciousRecord]:
        return self._by_package.get((ecosystem, normalise_name(ecosystem, name)), [])


def package_dir(root: Path, ecosystem: str, name: str) -> Path | None:
    """Where a package's records live in an OSSF checkout (``root`` = repo root)."""
    eco_dir = ECOSYSTEM_DIRS.get(ecosystem)
    if eco_dir is None:
        return None
    path = (root / "osv" / "malicious" / eco_dir / normalise_name(ecosystem, name)).resolve()
    base = (root / "osv" / "malicious" / eco_dir).resolve()
    # Package names come from SBOMs; never let one walk out of the checkout.
    if base not in path.parents:
        return None
    return path


def load_for_components(root: Path, components: Sequence[AssetComponent]) -> MaliciousIndex:
    """Read only the record directories of packages present in the SBOMs."""
    records: list[MaliciousRecord] = []
    seen: set[Path] = set()
    for item in components:
        comp = item.component
        if not comp.ecosystem:
            continue
        directory = package_dir(root, comp.ecosystem, comp.name)
        if directory is None or directory in seen or not directory.is_dir():
            continue
        seen.add(directory)
        for path in sorted(directory.glob("MAL-*.json")):
            records += parse_record(json.loads(path.read_bytes()))
    return MaliciousIndex(records)


def load_directory(directory: Path) -> MaliciousIndex:
    """Every ``*.json`` OSV record under a directory (Mode A fixtures, small mirrors)."""
    records: list[MaliciousRecord] = []
    for path in sorted(directory.rglob("*.json")):
        records += parse_record(json.loads(path.read_bytes()))
    return MaliciousIndex(records)


def match(index: MaliciousIndex, components: Sequence[AssetComponent]) -> list[Observation]:
    out: list[Observation] = []
    for item in components:
        comp = item.component
        if not comp.ecosystem:
            continue
        for record in index.candidates(comp.ecosystem, comp.name):
            result = osv_affects(record.affected, comp.ecosystem, comp.version)
            if not result.affected:
                continue
            flags: tuple[str, ...] = ()
            if result.reason in {"listed_version", "all_versions"}:
                confidence = 1.0
            elif result.exact:
                confidence = 0.98
            else:
                confidence = 0.90
                flags = ("version_range_approx",)
            out.append(
                Observation(
                    kind=FindingKind.MALICIOUS_PACKAGE,
                    asset_fqdn=item.fqdn,
                    component=comp,
                    identifier=record.id,
                    title=record.summary,
                    source=Source.OSSF_MALICIOUS,
                    confidence=confidence,
                    severity="CRITICAL",
                    flags=flags,
                    evidence=(
                        Evidence(
                            source="ossf:malicious-packages",
                            kind="osv_record",
                            value=f"{record.id} {result.reason} {comp.label}",
                            reference=record.source_url,
                        ),
                        Evidence(
                            source="sbom",
                            kind="sbom_component",
                            value=comp.label,
                            reference=item.bom_reference,
                        ),
                    ),
                    details={"match": result.reason, "osv_modified": record.modified},
                )
            )
    return out

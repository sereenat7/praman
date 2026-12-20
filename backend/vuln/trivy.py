"""Aqua Trivy: backport-aware OS advisories and IaC/container misconfigurations (Workstream D).

Invocations (built here, run by the activity through ``ToolBox``):

* ``trivy sbom --format json --list-all-pkgs --scanners vuln <bom.json>``:
  vulnerabilities of SBOM components. OS packages are checked against the
  distro's own advisories (Red Hat, Debian, Ubuntu, Alpine, ...), which account
  for fixes backported into older-looking versions.
* ``trivy image ...``: same for container images (Mode B registries).
* ``trivy config --format json <dir>``: IaC / Dockerfile / Compose / Kubernetes checks.

With ``TRIVY_OFFLINE=true`` the vulnerability DB is never downloaded
(``--skip-db-update --offline-scan``); it comes from the scanner image or the
bank's OCI mirror (``TRIVY_DB_REPOSITORY``).

Report schema (``SchemaVersion: 2``): ``Results[]`` with ``Class``
(``os-pkgs`` / ``lang-pkgs`` / ``config``), ``Packages[]`` (``--list-all-pkgs``),
``Vulnerabilities[]`` and ``Misconfigurations[]``.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from typing import Any

from intel.models import Evidence
from vuln import confidence
from vuln.models import Component, CvssInfo, FindingKind, Observation, Source
from vuln.purl import component_from_purl

TRIVY = "trivy"


def _common(offline: bool, db_repository: str | None) -> list[str]:
    argv = ["--format", "json", "--quiet"]
    if offline:
        argv += ["--skip-db-update", "--offline-scan"]
    elif db_repository:
        argv += ["--db-repository", db_repository]
    return argv


def sbom_argv(path: str, *, offline: bool, db_repository: str | None = None) -> list[str]:
    return [
        TRIVY,
        "sbom",
        *_common(offline, db_repository),
        "--list-all-pkgs",
        "--scanners",
        "vuln",
        path,
    ]


def image_argv(image: str, *, offline: bool, db_repository: str | None = None) -> list[str]:
    if image.startswith("-"):
        raise ValueError(f"image reference may not start with '-': {image!r}")
    return [
        TRIVY,
        "image",
        *_common(offline, db_repository),
        "--list-all-pkgs",
        "--scanners",
        "vuln",
        image,
    ]


def config_argv(path: str) -> list[str]:
    # `trivy config` is misconfiguration-only and has no --scanners flag; the checks are
    # bundled with Trivy, so no DB is needed.
    return [TRIVY, "config", "--format", "json", "--quiet", path]


@dataclass
class TrivyReport:
    """What one Trivy run says about one artifact."""

    observations: list[Observation] = field(default_factory=list)
    os_packages: dict[tuple[str, str], str] = field(default_factory=dict)
    """OS packages Trivy evaluated: (host, package name) -> full installed version."""
    reported: set[tuple[str, str, str]] = field(default_factory=set)
    """(host, package name, vulnerability id) triples Trivy reported, any status."""
    os_family: str | None = None


def _decimal(value: Any) -> Decimal | None:
    if value is None or value == "":
        return None
    try:
        return Decimal(str(value))
    except InvalidOperation:
        return None


def _cvss(raw: Mapping[str, Any] | None) -> tuple[CvssInfo, ...]:
    out: list[CvssInfo] = []
    for source, scores in sorted((raw or {}).items()):
        if not isinstance(scores, Mapping):
            continue
        if scores.get("V40Vector") or scores.get("V40Score") is not None:
            out.append(
                CvssInfo(
                    version="4.0",
                    vector=scores.get("V40Vector"),
                    base_score=_decimal(scores.get("V40Score")),
                    source=source,
                )
            )
        if scores.get("V3Vector") or scores.get("V3Score") is not None:
            vector = scores.get("V3Vector")
            version = "3.0" if vector and str(vector).startswith("CVSS:3.0") else "3.1"
            out.append(
                CvssInfo(
                    version=version,
                    vector=vector,
                    base_score=_decimal(scores.get("V3Score")),
                    source=source,
                )
            )
    return tuple(out)


def _installed(pkg: Mapping[str, Any]) -> str:
    version = str(pkg.get("Version", ""))
    if release := pkg.get("Release"):
        version = f"{version}-{release}"
    if epoch := pkg.get("Epoch"):
        version = f"{epoch}:{version}"
    return version


def _component(vuln: Mapping[str, Any]) -> Component:
    purl = (vuln.get("PkgIdentifier") or {}).get("PURL")
    if purl:
        try:
            return component_from_purl(str(purl))
        except ValueError:
            pass
    return Component(name=str(vuln.get("PkgName", "unknown")), version=vuln.get("InstalledVersion"))


def parse(
    report: Mapping[str, Any] | None,
    *,
    hosts: Sequence[str],
    artifact: str,
    location: str | None = None,
) -> TrivyReport:
    """Turn one Trivy JSON report into observations for every host running the artifact.

    ``artifact`` names what was scanned (SBOM reference, image, directory) for evidence.
    ``location`` is used for IaC results, which belong to files rather than hosts.
    """
    out = TrivyReport()
    if not report:
        return out
    metadata = report.get("Metadata") or {}
    if os_info := metadata.get("OS"):
        out.os_family = f"{os_info.get('Family', '')} {os_info.get('Name', '')}".strip() or None
    for result in report.get("Results") or []:
        cls = str(result.get("Class", ""))
        target = str(result.get("Target", artifact))
        if cls == "os-pkgs":
            for pkg in result.get("Packages") or []:
                for host in hosts:
                    out.os_packages[(host, str(pkg.get("Name", "")))] = _installed(pkg)
        for vuln in result.get("Vulnerabilities") or []:
            for host in hosts:
                out.reported.add(
                    (host, str(vuln.get("PkgName", "")), str(vuln.get("VulnerabilityID", "")))
                )
            out.observations += _vuln_observations(vuln, cls, hosts, artifact, target)
        for mis in result.get("Misconfigurations") or []:
            if str(mis.get("Status", "FAIL")).upper() != "FAIL":
                continue
            out.observations.append(_misconfig(mis, target, location))
    return out


def _vuln_observations(
    vuln: Mapping[str, Any], cls: str, hosts: Sequence[str], artifact: str, target: str
) -> list[Observation]:
    vid = str(vuln.get("VulnerabilityID", ""))
    if not vid:
        return []
    status = str(vuln.get("Status", "")).lower()
    if status in {"not_affected", "fixed"}:
        # Trivy lists these only for context; they are not open issues.
        return []
    component = _component(vuln)
    fixed = tuple(v.strip() for v in str(vuln.get("FixedVersion") or "").split(",") if v.strip())
    data_source = vuln.get("DataSource") or {}
    is_os = cls == "os-pkgs"
    flags = ("distro_will_not_fix",) if status in {"will_not_fix", "end_of_life"} else ()
    evidence = (
        Evidence(
            source=f"trivy:{data_source.get('ID') or cls}",
            kind="distro_advisory" if is_os else "ecosystem_advisory",
            value=f"{vid} {component.label} installed={vuln.get('InstalledVersion')} "
            f"fixed={','.join(fixed) or 'none'} status={status or 'affected'}",
            reference=vuln.get("PrimaryURL") or data_source.get("URL"),
        ),
        Evidence(source="trivy", kind="scanned_artifact", value=f"{artifact} :: {target}"),
    )
    aliases = tuple(str(v) for v in vuln.get("VendorIDs") or [])
    return [
        Observation(
            kind=FindingKind.CVE,
            asset_fqdn=host,
            component=component,
            identifier=vid,
            title=str(vuln.get("Title") or vid),
            source=Source.TRIVY,
            confidence=(
                confidence.TRIVY_OS_PACKAGE if is_os else confidence.TRIVY_LANGUAGE_PACKAGE
            ),
            severity=str(vuln.get("Severity") or "") or None,
            cvss=_cvss(vuln.get("CVSS")),
            aliases=aliases,
            fixed_versions=fixed,
            flags=flags,
            evidence=evidence,
            details={
                "trivy_class": cls,
                "trivy_status": status or "affected",
                "data_source": data_source.get("Name"),
            },
        )
        for host in hosts
    ]


def _misconfig(mis: Mapping[str, Any], target: str, location: str | None) -> Observation:
    cause = mis.get("CauseMetadata") or {}
    lines = f":{cause.get('StartLine')}-{cause.get('EndLine')}" if cause.get("StartLine") else ""
    path = f"{location}/{target}" if location and not target.startswith(location) else target
    check = str(mis.get("ID") or mis.get("AVDID") or "UNKNOWN")
    return Observation(
        kind=FindingKind.IAC_MISCONFIG,
        location=path,
        identifier=check,
        title=str(mis.get("Title") or check),
        source=Source.TRIVY,
        confidence=confidence.TRIVY_MISCONFIG,
        severity=str(mis.get("Severity") or "") or None,
        evidence=(
            Evidence(
                source="trivy:config",
                kind="iac_check",
                value=f"{check} {mis.get('Message') or mis.get('Description') or ''}".strip(),
                reference=f"{path}{lines}",
            ),
        ),
        details={
            "type": mis.get("Type"),
            "resolution": mis.get("Resolution"),
            "avd_id": mis.get("AVDID"),
            "references": list(mis.get("References") or [])[:10],
        },
    )


def merge_reports(reports: Iterable[TrivyReport]) -> TrivyReport:
    merged = TrivyReport()
    for report in reports:
        merged.observations += report.observations
        merged.os_packages.update(report.os_packages)
        merged.reported |= report.reported
        merged.os_family = merged.os_family or report.os_family
    return merged

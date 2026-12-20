"""Dependency-Track vs. Trivy for OS packages: distro backports (Workstream D, PRD edge case 6).

Dependency-Track's CPE-based matching compares upstream version numbers, so an
OS package whose distro backported the fix (e.g. RHEL ``openssl-libs
1.1.1k-7.el8_6`` for CVE-2022-0778, fixed upstream in 1.1.1n) still looks
vulnerable. Trivy evaluates the same package against the distro's own advisories.

Rule: a Dependency-Track CVE on an OS package (``rpm``/``deb``/``apk`` purl) is
flagged ``backport_suspected`` when Trivy evaluated that exact package on that
host and did **not** report the CVE (or any of its aliases). The finding keeps
its score; a VEX draft (``fixed``, ``distro_backport``) is attached for an
analyst to accept or reject (Risk Scoring.md §5). Nothing is suppressed here.
"""

from __future__ import annotations

from collections.abc import Sequence

from vuln.models import FindingKind, Observation, Source, VexDraft
from vuln.purl import OS_PACKAGE_TYPES, parse
from vuln.trivy import TrivyReport


def _os_package(observation: Observation) -> str | None:
    component = observation.component
    if component is None or component.purl is None:
        return None
    try:
        parsed = parse(component.purl)
    except ValueError:
        return None
    return parsed.name if parsed.type in OS_PACKAGE_TYPES else None


def flag_backports(observations: Sequence[Observation], trivy: TrivyReport) -> list[Observation]:
    out: list[Observation] = []
    for obs in observations:
        package = _os_package(obs)
        host = obs.asset_fqdn
        if (
            obs.kind is not FindingKind.CVE
            or obs.source is not Source.DEPENDENCY_TRACK
            or package is None
            or host is None
            or (host, package) not in trivy.os_packages
        ):
            out.append(obs)
            continue
        ids = {obs.identifier.upper(), *(a.upper() for a in obs.aliases)}
        reported = {vid.upper() for (h, p, vid) in trivy.reported if h == host and p == package}
        if ids & reported:
            out.append(obs)
            continue
        installed = trivy.os_packages[(host, package)]
        distro = trivy.os_family or "the distribution"
        draft = VexDraft(
            state="fixed",
            justification="distro_backport",
            detail=(
                f"Trivy evaluated {package} {installed} against {distro} security advisories "
                f"and did not report {obs.identifier}; the fix is likely backported."
            ),
            proposed_by="trivy",
        )
        out.append(
            obs.model_copy(
                update={
                    "flags": tuple(sorted({*obs.flags, "backport_suspected"})),
                    "vex_draft": draft,
                }
            )
        )
    return out

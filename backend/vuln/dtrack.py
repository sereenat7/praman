"""OWASP Dependency-Track v5.1+ (Hyades) REST client and parsers.

API v1 endpoints used (``X-Api-Key`` authentication):

* ``PUT /api/v1/bom``: upload a CycloneDX BOM (base64) with ``autoCreate``; returns ``token``.
* ``GET /api/v1/event/token/{token}``: ``{"processing": bool}`` until analysis is done.
* ``GET /api/v1/project/lookup?name=&version=``: project UUID.
* ``GET /api/v1/finding/project/{uuid}?suppressed=true``: findings with component,
  vulnerability (CVSS, EPSS, aliases), analysis (VEX state) and attribution.
* ``GET /api/v1/violation/project/{uuid}``: policy violations (license, security, operational).
* License policy management: ``/api/v1/license/{id}``, ``/api/v1/licenseGroup``,
  ``/api/v1/policy`` and ``/api/v1/policy/{uuid}/condition``.

Project UUIDs and component UUIDs are used only to call the API; they never
leave this module (CLAUDE.md hard never #3).
"""

from __future__ import annotations

import asyncio
import base64
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from typing import Any

import httpx

from adapters.base import AdapterError, AdapterErrorCode
from adapters.http import request
from intel.models import Evidence
from vuln import confidence
from vuln.models import Component, CvssInfo, FindingKind, Observation, Source
from vuln.purl import component_from_purl

ADAPTER = "dependency-track"

# Analyzers that match by purl / version range; everything else is CPE-based.
_PURL_ANALYZERS = frozenset(
    {
        "OSSINDEX_ANALYZER",
        "OSV_ANALYZER",
        "SNYK_ANALYZER",
        "GHSA",
        "VULNDB_ANALYZER",
        "TRIVY_ANALYZER",
    }
)
# DT analysis states that a human has decided (Risk Scoring.md §5).
VEX_STATES = {
    "NOT_AFFECTED": "not_affected",
    "FALSE_POSITIVE": "not_affected",
    "RESOLVED": "fixed",
    "EXPLOITABLE": "affected",
    "IN_TRIAGE": "under_investigation",
}


@dataclass(frozen=True)
class DtProject:
    name: str
    version: str
    uuid: str


class DependencyTrackClient:
    def __init__(self, base_url: str, api_key: str, http: httpx.AsyncClient) -> None:
        if not api_key:
            raise AdapterError(
                AdapterErrorCode.MISSING_CREDENTIALS, "DTRACK_API_KEY is not set", adapter=ADAPTER
            )
        self._base = base_url.rstrip("/")
        self._headers = {"X-Api-Key": api_key, "Accept": "application/json"}
        self._http = http

    async def _request(
        self, method: str, path: str, *, json: Any = None, params: Mapping[str, str] | None = None
    ) -> Any:
        response = await request(
            self._http,
            method,
            f"{self._base}{path}",
            adapter=ADAPTER,
            headers=self._headers,
            params=params,
            json=json,
        )
        if not response.content:
            return None
        try:
            return response.json()
        except ValueError as exc:
            raise AdapterError(
                AdapterErrorCode.MALFORMED_PAYLOAD, f"{path} did not return JSON", adapter=ADAPTER
            ) from exc

    async def upload_bom(self, *, project: str, version: str, bom: bytes) -> str:
        body = {
            "projectName": project,
            "projectVersion": version,
            "autoCreate": True,
            "bom": base64.b64encode(bom).decode("ascii"),
        }
        data = await self._request("PUT", "/api/v1/bom", json=body)
        token = (data or {}).get("token")
        if not token:
            raise AdapterError(
                AdapterErrorCode.MALFORMED_PAYLOAD, "BOM upload returned no token", adapter=ADAPTER
            )
        return str(token)

    async def wait_for(self, token: str, *, interval: float = 5.0, attempts: int = 120) -> None:
        for _ in range(attempts):
            data = await self._request("GET", f"/api/v1/event/token/{token}")
            if not (data or {}).get("processing", False):
                return
            await asyncio.sleep(interval)
        raise AdapterError(
            AdapterErrorCode.UNAVAILABLE, "BOM analysis did not finish in time", adapter=ADAPTER
        )

    async def project(self, name: str, version: str) -> DtProject:
        data = await self._request(
            "GET", "/api/v1/project/lookup", params={"name": name, "version": version}
        )
        if not data or "uuid" not in data:
            raise AdapterError(
                AdapterErrorCode.NOT_FOUND, f"project {name}@{version} not found", adapter=ADAPTER
            )
        return DtProject(name=name, version=version, uuid=str(data["uuid"]))

    async def findings(self, project: DtProject) -> list[dict[str, Any]]:
        data = await self._request(
            "GET", f"/api/v1/finding/project/{project.uuid}", params={"suppressed": "true"}
        )
        return list(data or [])

    async def violations(self, project: DtProject) -> list[dict[str, Any]]:
        data = await self._request(
            "GET", f"/api/v1/violation/project/{project.uuid}", params={"suppressed": "false"}
        )
        return list(data or [])

    # ------------------------------------------------------------ license policy management

    async def license_uuid(self, spdx_id: str) -> str | None:
        try:
            data = await self._request("GET", f"/api/v1/license/{spdx_id}")
        except AdapterError as exc:
            if exc.code is AdapterErrorCode.NOT_FOUND:
                return None
            raise
        return str(data["uuid"]) if data and data.get("uuid") else None

    async def license_groups(self) -> list[dict[str, Any]]:
        return list(await self._request("GET", "/api/v1/licenseGroup") or [])

    async def create_license_group(self, name: str) -> dict[str, Any]:
        return dict(await self._request("PUT", "/api/v1/licenseGroup", json={"name": name}))

    async def add_license_to_group(self, group_uuid: str, license_uuid: str) -> None:
        await self._request("POST", f"/api/v1/licenseGroup/{group_uuid}/license/{license_uuid}")

    async def remove_license_from_group(self, group_uuid: str, license_uuid: str) -> None:
        await self._request("DELETE", f"/api/v1/licenseGroup/{group_uuid}/license/{license_uuid}")

    async def policies(self) -> list[dict[str, Any]]:
        return list(await self._request("GET", "/api/v1/policy") or [])

    async def create_policy(self, name: str, violation_state: str) -> dict[str, Any]:
        body = {"name": name, "operator": "ANY", "violationState": violation_state}
        return dict(await self._request("PUT", "/api/v1/policy", json=body))

    async def update_policy(self, policy: Mapping[str, Any]) -> None:
        await self._request("POST", "/api/v1/policy", json=dict(policy))

    async def add_condition(self, policy_uuid: str, *, subject: str, value: str) -> None:
        body = {"subject": subject, "operator": "IS", "value": value}
        await self._request("PUT", f"/api/v1/policy/{policy_uuid}/condition", json=body)


# ---------------------------------------------------------------------------- parsers


def _decimal(value: Any, *, upper: int) -> Decimal | None:
    if value is None or value == "":
        return None
    try:
        number = Decimal(str(value))
    except InvalidOperation:
        return None
    return number if Decimal(0) <= number <= upper else None


def _component(raw: Mapping[str, Any]) -> Component:
    if purl := raw.get("purl"):
        try:
            return component_from_purl(str(purl))
        except ValueError:
            pass
    name = str(raw.get("name") or "unknown")
    if group := raw.get("group"):
        name = f"{group}:{name}"
    return Component(name=name, version=raw.get("version"))


def _cvss(vuln: Mapping[str, Any]) -> tuple[CvssInfo, ...]:
    source = str(vuln.get("source") or "dependency-track").lower()
    out: list[CvssInfo] = []
    v4_vector = vuln.get("cvssV4Vector")
    v4_score = _decimal(vuln.get("cvssV4Score"), upper=10)
    if v4_vector or v4_score is not None:
        out.append(CvssInfo(version="4.0", vector=v4_vector, base_score=v4_score, source=source))
    v3_vector = vuln.get("cvssV3Vector")
    v3_score = _decimal(vuln.get("cvssV3BaseScore"), upper=10)
    if v3_vector or v3_score is not None:
        version = "3.0" if v3_vector and str(v3_vector).startswith("CVSS:3.0") else "3.1"
        out.append(CvssInfo(version=version, vector=v3_vector, base_score=v3_score, source=source))
    return tuple(out)


def _aliases(vuln: Mapping[str, Any]) -> tuple[str, ...]:
    ids: set[str] = set()
    for alias in vuln.get("aliases") or []:
        if isinstance(alias, Mapping):
            ids |= {str(v) for v in alias.values() if v}
    ids.discard(str(vuln.get("vulnId")))
    return tuple(sorted(ids))


def cve_id(vuln_id: str, aliases: Sequence[str]) -> str:
    """Prefer the CVE identifier when DT reports a GHSA/OSV id with a CVE alias."""
    if vuln_id.upper().startswith("CVE-"):
        return vuln_id.upper()
    cves = sorted(a.upper() for a in aliases if a.upper().startswith("CVE-"))
    return cves[0] if cves else vuln_id


def parse_findings(
    findings: Sequence[Mapping[str, Any]], *, hosts: Sequence[str], project: str
) -> list[Observation]:
    out: list[Observation] = []
    for item in findings:
        vuln = item.get("vulnerability") or {}
        vuln_id = str(vuln.get("vulnId") or "")
        if not vuln_id:
            continue
        component = _component(item.get("component") or {})
        aliases = _aliases(vuln)
        identifier = cve_id(vuln_id, aliases)
        attribution = item.get("attribution") or {}
        analyzer = str(attribution.get("analyzerIdentity") or "INTERNAL_ANALYZER")
        purl_match = analyzer in _PURL_ANALYZERS
        analysis = item.get("analysis") or {}
        state = str(analysis.get("state") or "NOT_SET")
        flags: list[str] = []
        if not purl_match:
            flags.append("cpe_match")
        if analysis.get("isSuppressed"):
            flags.append("suppressed_in_dtrack")
        patched = str(vuln.get("patchedVersions") or "")
        fixed = tuple(v.strip() for v in patched.split(",") if v.strip())
        evidence = (
            Evidence(
                source=f"dependency-track:{analyzer.lower()}",
                kind="vulnerability_match",
                value=f"{identifier} ({vuln.get('source')}) on {component.label}",
                reference=attribution.get("referenceUrl"),
            ),
            Evidence(source="dependency-track", kind="project", value=project),
        )
        for host in hosts:
            out.append(
                Observation(
                    kind=FindingKind.CVE,
                    asset_fqdn=host,
                    component=component,
                    identifier=identifier,
                    title=str(vuln.get("title") or vuln.get("description") or identifier)[:300],
                    source=Source.DEPENDENCY_TRACK,
                    confidence=(
                        confidence.DTRACK_PURL_MATCH if purl_match else confidence.DTRACK_CPE_MATCH
                    ),
                    severity=str(vuln.get("severity") or "") or None,
                    cvss=_cvss(vuln),
                    epss=_decimal(vuln.get("epssScore"), upper=1),
                    epss_percentile=_decimal(vuln.get("epssPercentile"), upper=1),
                    aliases=aliases,
                    fixed_versions=fixed,
                    flags=tuple(flags),
                    evidence=evidence,
                    details={
                        "vex_state": VEX_STATES.get(state),
                        "dtrack_analysis_state": state,
                        "analyzer": analyzer,
                        "description": str(vuln.get("description") or "")[:2000],
                        "cwes": [c.get("cweId") for c in vuln.get("cwes") or [] if c.get("cweId")],
                        "published": vuln.get("published"),
                    },
                )
            )
    return out


def parse_violations(
    violations: Sequence[Mapping[str, Any]], *, hosts: Sequence[str], project: str
) -> list[Observation]:
    """License policy violations only; security/operational violations duplicate findings."""
    out: list[Observation] = []
    for item in violations:
        if str(item.get("type", "")).upper() != "LICENSE":
            continue
        condition = item.get("policyCondition") or {}
        policy = condition.get("policy") or {}
        policy_name = str(policy.get("name") or "license-policy")
        raw_component = item.get("component") or {}
        component = _component(raw_component)
        license_name = (
            (raw_component.get("resolvedLicense") or {}).get("licenseId")
            or raw_component.get("license")
            or condition.get("value")
        )
        if license_name and not component.licenses:
            component = component.model_copy(update={"licenses": (str(license_name),)})
        state = str(policy.get("violationState") or "FAIL").upper()
        for host in hosts:
            out.append(
                Observation(
                    kind=FindingKind.LICENSE_VIOLATION,
                    asset_fqdn=host,
                    component=component,
                    identifier=policy_name,
                    title=f"{license_name or 'license'} violates {policy_name}",
                    source=Source.DEPENDENCY_TRACK,
                    confidence=confidence.DTRACK_LICENSE_VIOLATION,
                    severity={"FAIL": "HIGH", "WARN": "MEDIUM"}.get(state, "LOW"),
                    evidence=(
                        Evidence(
                            source="dependency-track:policy",
                            kind="license_policy_violation",
                            value=f"{component.label} license={license_name} policy={policy_name} "
                            f"state={state}",
                        ),
                        Evidence(source="dependency-track", kind="project", value=project),
                    ),
                    details={"violation_state": state, "license": license_name},
                )
            )
    return out

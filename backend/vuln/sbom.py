"""Components per asset from the dual-mode SBOM feed.

The Phase 2 ``SbomDocument`` keeps the original CycloneDX bytes; licenses and CPEs
are read from them here so the adapter contract does not change. Each
application's components are attached to every CMDB host of that application,
exactly like Phase 3 ``fingerprint.sbom_findings``.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from adapters.base import AssetRecord, SbomDocument
from vuln.models import Component
from vuln.purl import component_from_purl


@dataclass(frozen=True)
class AssetComponent:
    fqdn: str
    application: str
    component: Component
    cpe: str | None
    bom_reference: str
    """``<application> sha256=<prefix>``: where an analyst finds the SBOM."""
    os_type: bool
    """CycloneDX ``operating-system`` component."""


def _licenses(raw: Mapping[str, Any]) -> tuple[str, ...]:
    out: list[str] = []
    for entry in raw.get("licenses") or []:
        if not isinstance(entry, Mapping):
            continue
        if expression := entry.get("expression"):
            out.append(str(expression))
            continue
        lic = entry.get("license") or {}
        if value := lic.get("id") or lic.get("name"):
            out.append(str(value))
    return tuple(out)


def cyclonedx_components(content: bytes) -> list[dict[str, Any]]:
    try:
        document = json.loads(content)
    except json.JSONDecodeError as exc:
        raise ValueError(f"SBOM is not valid CycloneDX JSON: {exc}") from exc
    components = document.get("components") or []
    return [c for c in components if isinstance(c, dict)]


def components_by_asset(
    sboms: Sequence[SbomDocument], cmdb: Sequence[AssetRecord]
) -> list[AssetComponent]:
    hosts_by_app: dict[str, list[str]] = {}
    for asset in cmdb:
        if asset.application:
            hosts_by_app.setdefault(asset.application, []).append(asset.fqdn)
    out: list[AssetComponent] = []
    for sbom in sboms:
        reference = f"{sbom.project_name} sha256={sbom.sha256[:16]}"
        hosts = sorted(hosts_by_app.get(sbom.project_name, []))
        for raw in cyclonedx_components(sbom.content):
            purl = raw.get("purl")
            name = str(raw.get("name") or "")
            if not purl and not name:
                continue
            licenses = _licenses(raw)
            if purl:
                try:
                    component = component_from_purl(str(purl), licenses=licenses)
                except ValueError:
                    component = Component(name=name or str(purl), version=raw.get("version"))
            else:
                component = Component(name=name, version=raw.get("version"), licenses=licenses)
            for fqdn in hosts:
                out.append(
                    AssetComponent(
                        fqdn=fqdn,
                        application=sbom.project_name,
                        component=component,
                        cpe=str(raw["cpe"]) if raw.get("cpe") else None,
                        bom_reference=reference,
                        os_type=raw.get("type") == "operating-system",
                    )
                )
    return out

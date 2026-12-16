"""T3.1 full-stack technology detection with deterministic confidence.

Sources and their :class:`~intel.confidence.SourceLayer`:

==========================  =================================================
CycloneDX SBOM / syft / cdx  ``sbom``                      (build manifest)
osquery results log          ``host_inventory``            (package DB, OS)
Coroot service map           ``runtime_ebpf``              (observed runtime)
cloudlist                    ``cloud_inventory``           (provider API)
versioned response header    ``http_header_versioned``     (``Server: nginx/1.24``)
CNAME / ASN / header sigs    ``dns_cname`` / ``asn_registry`` / wappalyzer layer
retire.js                    ``js_library_content`` / ``js_library_uri``
wappalyzergo                 ``wappalyzer_live`` (lab) / ``wappalyzer_archived``
passive dataset banner/CPE   ``passive_banner``
==========================  =================================================

All detections of the same (host, product, version) are merged; the merged
confidence is the strongest witness's (``tech_confidence`` with corroboration).
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Final

from adapters.base import AssetRecord, CloudResource, SbomComponent, SbomDocument
from intel.confidence import SourceLayer, tech_confidence
from intel.infra import providers_for
from intel.models import CapturedResponse, Evidence, HostObservation, TechCategory, TechFinding

# --------------------------------------------------------------------------- headers

_PRODUCT_VERSION = re.compile(
    r"^\s*([A-Za-z][A-Za-z0-9 ._+-]*?)[/ ]v?(\d+(?:\.\d+){0,3}[A-Za-z0-9.-]*)"
)
HEADER_CATEGORY: Final[dict[str, TechCategory]] = {
    "server": TechCategory.EDGE_SERVER,
    "x-powered-by": TechCategory.WEB_FRAMEWORK,
    "x-aspnet-version": TechCategory.WEB_FRAMEWORK,
    "x-generator": TechCategory.CMS,
}
_LANGUAGE_PRODUCTS: Final = {"php", "python", "perl", "ruby", "java", "node", "node.js"}


def header_findings(capture: CapturedResponse, *, now: datetime) -> list[TechFinding]:
    """``Server: nginx/1.24.0`` style headers that name product *and* version."""
    findings: list[TechFinding] = []
    for header, category in HEADER_CATEGORY.items():
        value = capture.headers.get(header)
        if not value:
            continue
        for part in re.split(r"[,;]|\s(?=[A-Za-z][\w.-]*/\d)", value):
            match = _PRODUCT_VERSION.match(part)
            if not match:
                continue
            product, version = match.group(1).strip(), match.group(2)
            cat = (
                TechCategory.LANGUAGE_RUNTIME if product.lower() in _LANGUAGE_PRODUCTS else category
            )
            findings.append(
                TechFinding(
                    fqdn=capture.fqdn,
                    category=cat,
                    product=_canonical(product),
                    version=version,
                    confidence=tech_confidence(
                        SourceLayer.HTTP_HEADER_VERSIONED, captured_at=capture.captured_at, now=now
                    ),
                    source_layer=SourceLayer.HTTP_HEADER_VERSIONED.value,
                    evidence=(_capture_evidence(capture, "http_header", f"{header}: {value}"),),
                )
            )
    return findings


# --------------------------------------------------------------------------- wappalyzergo

WAPPALYZER_CATEGORIES: Final[dict[str, TechCategory]] = {
    "web servers": TechCategory.EDGE_SERVER,
    "reverse proxies": TechCategory.EDGE_SERVER,
    "load balancers": TechCategory.EDGE_SERVER,
    "cdn": TechCategory.CDN,
    "security": TechCategory.WAF,
    "javascript frameworks": TechCategory.FRONTEND_FRAMEWORK,
    "ui frameworks": TechCategory.FRONTEND_FRAMEWORK,
    "javascript libraries": TechCategory.JS_LIBRARY,
    "cms": TechCategory.CMS,
    "blogs": TechCategory.CMS,
    "ecommerce": TechCategory.CMS,
    "programming languages": TechCategory.LANGUAGE_RUNTIME,
    "web frameworks": TechCategory.WEB_FRAMEWORK,
    "operating systems": TechCategory.OS,
    "databases": TechCategory.DATABASE,
    "paas": TechCategory.CLOUD_SERVICE,
    "iaas": TechCategory.CLOUD_SERVICE,
    "hosting": TechCategory.CLOUD_SERVICE,
}


def wappalyzer_input(capture: CapturedResponse) -> dict[str, Any]:
    """The JSON file ``wappalyzer-cli`` reads (``tools/wappalyzer-cli/main.go``)."""
    return {
        "url": capture.url,
        "headers": {k: [v] for k, v in capture.headers.items()},
        "body": capture.body,
    }


def parse_wappalyzer(
    capture: CapturedResponse, output: Mapping[str, Any], *, now: datetime
) -> list[TechFinding]:
    """``{"technologies": [{"name", "version", "categories"}]}`` from wappalyzer-cli."""
    layer = (
        SourceLayer.WAPPALYZER_LIVE
        if capture.source == "lab_fetch"
        else SourceLayer.WAPPALYZER_ARCHIVED
    )
    findings: list[TechFinding] = []
    for tech in output.get("technologies") or []:
        if not isinstance(tech, Mapping) or not tech.get("name"):
            continue
        categories = [str(c).lower() for c in tech.get("categories") or []]
        category = next(
            (WAPPALYZER_CATEGORIES[c] for c in categories if c in WAPPALYZER_CATEGORIES),
            TechCategory.OTHER,
        )
        version = str(tech.get("version") or "").strip() or None
        findings.append(
            TechFinding(
                fqdn=capture.fqdn,
                category=category,
                product=str(tech["name"]),
                version=version,
                confidence=tech_confidence(layer, captured_at=capture.captured_at, now=now),
                source_layer=layer.value,
                evidence=(
                    _capture_evidence(
                        capture,
                        "wappalyzer_match",
                        _wappalyzer_label(str(tech["name"]), version, categories),
                    ),
                ),
            )
        )
    return findings


# --------------------------------------------------------------------------- retire.js


@dataclass(frozen=True)
class ScriptFile:
    """A script written to disk for retire.js, mapped back to where it came from."""

    filename: str
    capture: CapturedResponse
    url: str


def parse_retire(
    report: Mapping[str, Any], files: Mapping[str, ScriptFile], *, now: datetime
) -> list[TechFinding]:
    """retire.js ``--outputformat json``: ``{"data": [{"file", "results": [...]}]}``."""
    findings: list[TechFinding] = []
    for entry in report.get("data") or []:
        if not isinstance(entry, Mapping):
            continue
        name = str(entry.get("file") or "").rsplit("/", 1)[-1]
        origin = files.get(name)
        if origin is None:
            continue
        for result in entry.get("results") or []:
            if not isinstance(result, Mapping) or not result.get("component"):
                continue
            detection = str(result.get("detection") or "").lower()
            layer = (
                SourceLayer.JS_LIBRARY_CONTENT
                if detection in {"filecontent", "hash", "ast"}
                else SourceLayer.JS_LIBRARY_URI
            )
            vulns = [v for v in result.get("vulnerabilities") or [] if isinstance(v, Mapping)]
            identifiers = sorted(
                {i for v in vulns for i in ((v.get("identifiers") or {}).get("CVE") or [])}
            )
            findings.append(
                TechFinding(
                    fqdn=origin.capture.fqdn,
                    category=TechCategory.JS_LIBRARY,
                    product=str(result["component"]),
                    version=_opt(result.get("version")),
                    confidence=tech_confidence(
                        layer, captured_at=origin.capture.captured_at, now=now
                    ),
                    source_layer=layer.value,
                    evidence=(
                        _capture_evidence(
                            origin.capture,
                            "javascript_file",
                            f"{origin.url} ({detection or 'match'})",
                        ),
                    ),
                    vulnerable_hint=(
                        {"advisories": len(vulns), "cve": identifiers,
                         "severities": sorted({str(v.get("severity")) for v in vulns})}
                        if vulns else None
                    ),
                )
            )  # fmt: skip
    return findings


def script_files(captures: Sequence[CapturedResponse]) -> dict[str, tuple[ScriptFile, str]]:
    """Name -> (origin, content) for every captured script.

    Scripts without a body are written as empty files named after the URL's last
    segment, so retire.js can still match on the filename.
    """
    out: dict[str, tuple[ScriptFile, str]] = {}
    for c_index, capture in enumerate(captures):
        for s_index, script in enumerate(capture.scripts):
            base = re.sub(r"[^A-Za-z0-9._-]", "_", script.url.split("?", 1)[0].rsplit("/", 1)[-1])
            base = base if base.endswith(".js") else f"{base or 'script'}.js"
            name = f"c{c_index}s{s_index}-{base}"
            out[name] = (ScriptFile(name, capture, script.url), script.content or "")
    return out


# --------------------------------------------------------------------------- inventories


def sbom_findings(
    sboms: Sequence[SbomDocument], cmdb: Sequence[AssetRecord], *, source: str = "sbom"
) -> list[TechFinding]:
    """Components of each application's SBOM, attached to every CMDB host of that app."""
    hosts_by_app: dict[str, list[str]] = {}
    for asset in cmdb:
        if asset.application:
            hosts_by_app.setdefault(asset.application, []).append(asset.fqdn)
    findings: list[TechFinding] = []
    for sbom in sboms:
        reference = f"{sbom.project_name} sha256={sbom.sha256[:16]}"
        for fqdn in sorted(hosts_by_app.get(sbom.project_name, [])):
            findings += sbom_findings_for_components(
                fqdn, sbom.components, source=source, reference=reference
            )
    return findings


def sbom_findings_for_components(
    fqdn: str,
    components: Sequence[SbomComponent],
    *,
    source: str,
    reference: str | None = None,
) -> list[TechFinding]:
    """One SBOM-layer finding per component (CI SBOMs, syft and cdxgen share this path)."""
    findings: list[TechFinding] = []
    for component in components:
        product = f"{component.group}:{component.name}" if component.group else component.name
        findings.append(
            TechFinding(
                fqdn=fqdn,
                category=(
                    TechCategory.OS
                    if component.type == "operating-system"
                    else TechCategory.LIBRARY
                ),
                product=product,
                version=component.version,
                confidence=tech_confidence(SourceLayer.SBOM),
                source_layer=SourceLayer.SBOM.value,
                evidence=(
                    Evidence(
                        source=source,
                        kind="sbom_component",
                        value=component.purl or f"{product}@{component.version or '?'}",
                        reference=reference or source,
                    ),
                ),
            )
        )
    return findings


def parse_cyclonedx_components(document: Mapping[str, Any]) -> list[dict[str, str | None]]:
    """Components from syft (``-o cyclonedx-json``) or cdxgen output."""
    out: list[dict[str, str | None]] = []
    for component in document.get("components") or []:
        if isinstance(component, Mapping) and component.get("name"):
            out.append(
                {
                    "type": _opt(component.get("type")) or "library",
                    "name": str(component["name"]),
                    "version": _opt(component.get("version")),
                    "group": _opt(component.get("group")),
                    "purl": _opt(component.get("purl")),
                }
            )
    return out


OSQUERY_PACKAGE_QUERIES: Final = (
    "deb_packages",
    "rpm_packages",
    "apk_packages",
    "python_packages",
    "npm_packages",
)
_RUNTIME_PACKAGES: Final = re.compile(
    r"^(openjdk|temurin|java-|python3?(\.\d+)?$|nodejs|node$|php\d|ruby|golang|dotnet)", re.I
)
_DATABASE_PACKAGES: Final = re.compile(
    r"^(postgresql|mysql|mariadb|redis|mongodb|oracle|mssql)", re.I
)
_EDGE_PACKAGES: Final = re.compile(r"^(nginx|apache2|httpd|haproxy|envoy|tomcat)", re.I)


def osquery_findings(rows: Iterable[Mapping[str, Any]]) -> list[TechFinding]:
    """osquery filesystem-logger result lines (``name``, ``hostIdentifier``, ``columns``)."""
    findings: list[TechFinding] = []
    for row in rows:
        query = str(row.get("name") or "").rsplit("/", 1)[-1]
        host = str(row.get("hostIdentifier") or "")
        columns = row.get("columns") or {}
        if not host or not isinstance(columns, Mapping) or row.get("action") == "removed":
            continue
        if query == "os_version":
            product, version = str(columns.get("name") or ""), _opt(columns.get("version"))
            category = TechCategory.OS
        elif query in OSQUERY_PACKAGE_QUERIES:
            product, version = str(columns.get("name") or ""), _opt(columns.get("version"))
            category = (
                TechCategory.LANGUAGE_RUNTIME if _RUNTIME_PACKAGES.match(product)
                else TechCategory.DATABASE if _DATABASE_PACKAGES.match(product)
                else TechCategory.EDGE_SERVER if _EDGE_PACKAGES.match(product)
                else TechCategory.LIBRARY
            )  # fmt: skip
        else:
            continue
        if not product:
            continue
        findings.append(
            TechFinding(
                fqdn=host,
                category=category,
                product=product,
                version=version,
                confidence=tech_confidence(SourceLayer.HOST_INVENTORY),
                source_layer=SourceLayer.HOST_INVENTORY.value,
                evidence=(
                    Evidence(
                        source="osquery", kind=query, value=f"{product} {version or ''}".strip()
                    ),
                ),
            )
        )
    return findings


COROOT_TYPES: Final[dict[str, tuple[TechCategory, str]]] = {
    "postgres": (TechCategory.DATABASE, "PostgreSQL"),
    "mysql": (TechCategory.DATABASE, "MySQL"),
    "redis": (TechCategory.DATABASE, "Redis"),
    "mongodb": (TechCategory.DATABASE, "MongoDB"),
    "java": (TechCategory.LANGUAGE_RUNTIME, "Java"),
    "golang": (TechCategory.LANGUAGE_RUNTIME, "Go"),
    "python": (TechCategory.LANGUAGE_RUNTIME, "Python"),
    "nodejs": (TechCategory.LANGUAGE_RUNTIME, "Node.js"),
    "dotnet": (TechCategory.LANGUAGE_RUNTIME, ".NET"),
    "nginx": (TechCategory.EDGE_SERVER, "nginx"),
    "envoy": (TechCategory.EDGE_SERVER, "Envoy"),
    "kafka": (TechCategory.OTHER, "Apache Kafka"),
}


def coroot_findings(
    applications: Iterable[Mapping[str, Any]], cmdb: Sequence[AssetRecord]
) -> list[TechFinding]:
    """Coroot service-map applications (``name``, ``types``) mapped to CMDB hosts by application."""
    hosts_by_app: dict[str, list[str]] = {}
    for asset in cmdb:
        if asset.application:
            hosts_by_app.setdefault(asset.application, []).append(asset.fqdn)
    findings: list[TechFinding] = []
    for app in applications:
        name = str(app.get("name") or "")
        for raw_type in app.get("types") or []:
            mapped = COROOT_TYPES.get(str(raw_type).lower())
            if mapped is None:
                continue
            category, product = mapped
            for fqdn in sorted(hosts_by_app.get(name, [])):
                findings.append(
                    TechFinding(
                        fqdn=fqdn,
                        category=category,
                        product=product,
                        version=None,
                        confidence=tech_confidence(SourceLayer.RUNTIME_EBPF),
                        source_layer=SourceLayer.RUNTIME_EBPF.value,
                        evidence=(
                            Evidence(
                                source="coroot",
                                kind="ebpf_service_type",
                                value=f"{name}: {raw_type}",
                            ),
                        ),
                    )
                )
    return findings


def cloud_findings(resources: Sequence[CloudResource], hosts: Iterable[str]) -> list[TechFinding]:
    wanted = set(hosts)
    findings: list[TechFinding] = []
    for resource in resources:
        fqdn = (resource.dns_name or "").lower()
        if fqdn not in wanted or not resource.service:
            continue
        findings.append(
            TechFinding(
                fqdn=fqdn,
                category=TechCategory.CLOUD_SERVICE,
                product=f"{resource.provider.upper()} {resource.service.upper()}",
                version=None,
                confidence=tech_confidence(SourceLayer.CLOUD_INVENTORY),
                source_layer=SourceLayer.CLOUD_INVENTORY.value,
                evidence=(
                    Evidence(
                        source="cloudlist",
                        kind="cloud_resource",
                        value=(
                            f"{resource.provider} {resource.service} account {resource.account_id}"
                        ),
                    ),
                ),
            )
        )
    return findings


def edge_findings(
    host: HostObservation,
    captures: Sequence[CapturedResponse],
    cloud: Sequence[CloudResource],
    *,
    now: datetime,
) -> list[TechFinding]:
    """CDN / WAF / cloud edge from CNAME, ASN registry and response-header signatures."""
    findings: list[TechFinding] = []
    for hit in providers_for(host, captures, cloud):
        if hit.via == "cloud_inventory":
            continue  # covered by cloud_findings with service detail
        layer = {
            "cname": SourceLayer.DNS_CNAME,
            "asn": SourceLayer.ASN_REGISTRY,
            "tag": SourceLayer.ASN_REGISTRY,
        }.get(hit.via, SourceLayer.WAPPALYZER_ARCHIVED)
        captured_at = hit.evidence.observed_at if hit.via == "header" else None
        for flag, category in (
            ("waf", TechCategory.WAF),
            ("cdn", TechCategory.CDN),
            ("cloud", TechCategory.CLOUD_SERVICE),
        ):
            if getattr(hit.provider, flag):
                findings.append(
                    TechFinding(
                        fqdn=host.fqdn,
                        category=category,
                        product=hit.provider.name,
                        confidence=tech_confidence(layer, captured_at=captured_at, now=now),
                        source_layer=layer.value,
                        evidence=(hit.evidence,),
                    )
                )
                break
    return findings


def passive_findings(
    technologies: Iterable[tuple[str, str, Evidence]], hosts: Iterable[HostObservation]
) -> list[TechFinding]:
    """BBOT passive TECHNOLOGY events (CPEs) and dataset banners."""
    findings: list[TechFinding] = []
    for fqdn, tech, evidence in technologies:
        product, version = _from_cpe(tech)
        findings.append(_passive(fqdn, product, version, evidence))
    for host in hosts:
        for port in host.ports:
            if port.product:
                findings.append(
                    _passive(
                        host.fqdn,
                        port.product,
                        None,
                        Evidence(source=port.source, kind="service_banner",
                                 value=f"{port.ip}:{port.port} {port.banner or port.product}"),
                    )
                )  # fmt: skip
    return findings


def _passive(fqdn: str, product: str, version: str | None, evidence: Evidence) -> TechFinding:
    return TechFinding(
        fqdn=fqdn,
        category=TechCategory.OTHER,
        product=product,
        version=version,
        confidence=tech_confidence(SourceLayer.PASSIVE_BANNER),
        source_layer=SourceLayer.PASSIVE_BANNER.value,
        evidence=(evidence,),
    )


# --------------------------------------------------------------------------- merge


def merge(findings: Iterable[TechFinding]) -> list[TechFinding]:
    """One finding per (host, product, version). Independent witnesses raise confidence to the
    strongest layer; evidence from every witness is kept. A specific category beats ``other``."""
    groups: dict[tuple[str, str, str], list[TechFinding]] = {}
    for finding in findings:
        groups.setdefault(finding.identity, []).append(finding)
    merged: list[TechFinding] = []
    for key in sorted(groups):
        items = sorted(groups[key], key=lambda f: -f.confidence)
        best = items[0]
        layers = [SourceLayer(f.source_layer) for f in items]
        category = next(
            (f.category for f in items if f.category is not TechCategory.OTHER), best.category
        )
        evidence: list[Evidence] = []
        for f in items:
            for ev in f.evidence:
                if ev not in evidence:
                    evidence.append(ev)
        hint = next((f.vulnerable_hint for f in items if f.vulnerable_hint), None)
        merged.append(
            best.model_copy(
                update={
                    "category": category,
                    "confidence": best.confidence,
                    "source_layer": "+".join(dict.fromkeys(layer.value for layer in layers)),
                    "evidence": tuple(evidence[:10]),
                    "vulnerable_hint": hint,
                }
            )
        )
    return merged


# --------------------------------------------------------------------------- helpers


_CANONICAL: Final[dict[str, str]] = {
    "nginx": "nginx",
    "apache": "Apache HTTP Server",
    "apache-coyote": "Apache Tomcat",
    "apache-cxf": "Apache CXF",
    "microsoft-iis": "Microsoft IIS",
    "php": "PHP",
    "express": "Express",
}


def _canonical(product: str) -> str:
    return _CANONICAL.get(product.strip().lower(), product.strip())


def _from_cpe(value: str) -> tuple[str, str | None]:
    if value.startswith("cpe:"):
        parts = value.replace("cpe:2.3:", "cpe:/").split(":")
        # cpe:/a:vendor:product:version
        if len(parts) >= 4:
            vendor, product = parts[2], parts[3]
            version = parts[4] if len(parts) > 4 and parts[4] not in {"*", "-", ""} else None
            name = product.replace("_", " ")
            if vendor and vendor.lower() not in product.lower():
                name = f"{vendor.replace('_', ' ').title()} {name.title()}"
            return name, version
    return value, None


def _wappalyzer_label(name: str, version: str | None, categories: Sequence[str]) -> str:
    label = f"{name} {version}" if version else name
    return f"{label} ({', '.join(categories)})"


def _capture_evidence(capture: CapturedResponse, kind: str, value: str) -> Evidence:
    return Evidence(
        source=capture.source,
        kind=kind,
        value=value,
        observed_at=capture.captured_at,
        reference=capture.reference or capture.url,
    )


def _opt(value: Any) -> str | None:
    text = str(value).strip() if value is not None else ""
    return text or None

"""T3.1 technology detection: every source, deterministic confidence 0.40-1.00, merge."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest

from adapters.base import AssetRecord, CloudResource, SbomDocument
from adapters.mode_a_sim import SimCloudAdapter, SimCsvAssetAdapter, SimSbomAdapter
from app.config import REPO_ROOT
from intel.confidence import TECH_CONFIDENCE, SourceLayer, tech_confidence
from intel.fingerprint import (
    cloud_findings,
    coroot_findings,
    edge_findings,
    header_findings,
    merge,
    osquery_findings,
    parse_cyclonedx_components,
    parse_retire,
    parse_wappalyzer,
    passive_findings,
    sbom_findings,
    script_files,
    wappalyzer_input,
)
from intel.models import (
    ArchivedScript,
    CapturedResponse,
    DnsRecord,
    Evidence,
    HostObservation,
    TechCategory,
)
from tests.unit.adapter_fixtures import build, make_context

NOW = datetime(2026, 12, 16, tzinfo=UTC)


def lab_capture(
    host: str, headers: dict[str, str], *, source: str = "lab_fetch"
) -> CapturedResponse:
    return CapturedResponse(
        url=f"http://{host}/healthz",
        fqdn=host,
        captured_at=NOW,
        source=source,
        headers=headers,
        body="<html><script src='/js/jquery-1.12.4.min.js'></script></html>",
        scripts=(
            ArchivedScript(
                url=f"http://{host}/js/jquery-1.12.4.min.js", content="/*! jQuery v1.12.4 */"
            ),
        ),
    )


@pytest.fixture
async def cmdb() -> list[AssetRecord]:
    return await build(
        SimCsvAssetAdapter, "sim_csv://sim/data/cmdb_assets.csv", make_context()
    ).collect()


@pytest.fixture
async def sboms() -> list[SbomDocument]:
    return await build(SimSbomAdapter, "sim_sbom://sim/sboms/", make_context()).collect()


@pytest.fixture
async def cloud() -> list[CloudResource]:
    return await build(
        SimCloudAdapter, "sim_cloud://sim/data/cloudlist.json", make_context()
    ).collect()


# ----------------------------------------------------------------------------- confidence


def test_confidence_table_within_t31_bounds() -> None:
    assert all(0.40 <= v <= 1.0 for v in TECH_CONFIDENCE.values())
    old = NOW - timedelta(days=400)
    stale = tech_confidence(SourceLayer.WAPPALYZER_ARCHIVED, captured_at=old, now=NOW)
    assert stale == pytest.approx(0.60)
    assert tech_confidence(SourceLayer.PASSIVE_BANNER, captured_at=old, now=NOW) == 0.45
    assert (
        tech_confidence(SourceLayer.PASSIVE_BANNER, corroborating_layers=[SourceLayer.SBOM]) == 1.0
    )


# ----------------------------------------------------------------------------- headers + wappalyzer


@pytest.mark.parametrize(
    ("headers", "expected"),
    [
        (
            {"server": "nginx/1.24.0", "x-powered-by": "Express"},
            {("nginx", "1.24.0", "edge_server")},
        ),
        ({"server": "Apache-Coyote/1.1"}, {("Apache Tomcat", "1.1", "edge_server")}),
        ({"x-powered-by": "PHP/8.1.2"}, {("PHP", "8.1.2", "language_runtime")}),
        (
            {"server": "Apache/2.4.41 (Ubuntu) OpenSSL/1.1.1f"},
            {("Apache HTTP Server", "2.4.41", "edge_server"), ("OpenSSL", "1.1.1f", "edge_server")},
        ),
        ({"server": "uvicorn"}, set()),
    ],
)
def test_versioned_headers(headers: dict[str, str], expected: set[tuple[str, str, str]]) -> None:
    found = header_findings(lab_capture("netbanking.labbank.local", headers), now=NOW)
    assert {(f.product, f.version, f.category.value) for f in found} == expected
    assert all(f.confidence == 0.90 for f in found)


def test_wappalyzer_layers_differ_for_lab_and_archive() -> None:
    output = {
        "technologies": [
            {"name": "jQuery", "version": "1.12.4", "categories": ["JavaScript libraries"]}
        ]
    }
    lab = parse_wappalyzer(lab_capture("a.labbank.local", {}), output, now=NOW)[0]
    archived = parse_wappalyzer(
        lab_capture("a.labbank.local", {}, source="urlscan"), output, now=NOW
    )[0]
    assert (lab.source_layer, lab.confidence) == ("wappalyzer_live", 0.80)
    assert (archived.source_layer, archived.confidence) == ("wappalyzer_archived", 0.75)
    assert lab.category is TechCategory.JS_LIBRARY


def test_wappalyzer_input_shape() -> None:
    payload = wappalyzer_input(lab_capture("a.labbank.local", {"server": "nginx"}))
    assert payload["headers"] == {"server": ["nginx"]}
    json.dumps(payload)


# ----------------------------------------------------------------------------- retire.js


def test_retire_content_and_uri_detections() -> None:
    capture = lab_capture("netbanking.labbank.local", {})
    files = script_files([capture])
    (name,) = files
    assert name.endswith("jquery-1.12.4.min.js")
    report = {
        "data": [
            {
                "file": f"/scan/{name}",
                "results": [
                    {
                        "component": "jquery",
                        "version": "1.12.4",
                        "detection": "filecontent",
                        "vulnerabilities": [
                            {"severity": "medium", "identifiers": {"CVE": ["CVE-2020-11022"]}},
                            {"severity": "medium", "identifiers": {"CVE": ["CVE-2020-11023"]}},
                        ],
                    }
                ],
            },
            {"file": "/scan/unknown.js", "results": [{"component": "x", "version": "1"}]},
        ]
    }
    (finding,) = parse_retire(report, {k: v[0] for k, v in files.items()}, now=NOW)
    assert finding.source_layer == "js_library_content"
    assert finding.confidence == 0.85
    assert finding.vulnerable_hint == {
        "advisories": 2,
        "cve": ["CVE-2020-11022", "CVE-2020-11023"],
        "severities": ["medium"],
    }


# ----------------------------------------------------------------------------- inventories


async def test_sbom_components_attach_to_cmdb_hosts(
    sboms: list[SbomDocument], cmdb: list[AssetRecord]
) -> None:
    found = sbom_findings(sboms, cmdb)
    hosts = {f.fqdn for f in found}
    # payments-service SBOM covers prod and dev payments hosts (same application in the CMDB).
    assert {"payments.labbank.local", "dev-payments.labbank.local"} <= hosts
    assert all(f.confidence == 1.0 and f.source_layer == "sbom" for f in found)
    log4j = [f for f in found if "log4j" in f.product and f.fqdn == "payments.labbank.local"]
    assert log4j
    assert log4j[0].evidence[0].value.startswith("pkg:")


def test_osquery_log() -> None:
    rows = [
        json.loads(line)
        for line in (REPO_ROOT / "sim/data/osquery_results.log").read_text().splitlines()
    ]
    found = osquery_findings(rows)
    keyed = {(f.fqdn, f.product): f for f in found}
    assert (
        keyed[("payments.labbank.local", "openjdk-17-jre-headless")].category
        is TechCategory.LANGUAGE_RUNTIME
    )
    assert keyed[("netbanking.labbank.local", "nginx")].category is TechCategory.EDGE_SERVER
    assert (
        keyed[("corebanking.labbank.local", "postgresql15-server")].category
        is TechCategory.DATABASE
    )
    assert (
        keyed[("corebanking.labbank.local", "Red Hat Enterprise Linux")].category is TechCategory.OS
    )
    assert ("graphql.labbank.local", "python3.10") not in keyed  # removed package
    assert all(f.confidence == 0.98 for f in found)


async def test_coroot_service_map(cmdb: list[AssetRecord]) -> None:
    apps = json.loads((REPO_ROOT / "sim/data/coroot_applications.json").read_text())["applications"]
    found = coroot_findings(apps, cmdb)
    assert ("corebanking.labbank.local", "PostgreSQL") in {(f.fqdn, f.product) for f in found}
    assert all(f.source_layer == "runtime_ebpf" and f.confidence == 0.95 for f in found)


async def test_cloud_inventory(cloud: list[CloudResource]) -> None:
    found = cloud_findings(cloud, ["payments.labbank.local", "netbanking.labbank.local"])
    assert {(f.fqdn, f.product) for f in found} == {
        ("payments.labbank.local", "AWS EC2"),
        ("netbanking.labbank.local", "AWS ELB"),
    }


def test_cyclonedx_parser() -> None:
    doc = {
        "components": [
            {
                "type": "library",
                "name": "log4j-core",
                "group": "org.apache.logging.log4j",
                "version": "2.14.1",
            },
            {"x": 1},
        ]
    }
    assert parse_cyclonedx_components(doc) == [
        {
            "type": "library",
            "name": "log4j-core",
            "version": "2.14.1",
            "group": "org.apache.logging.log4j",
            "purl": None,
        }
    ]


def test_edge_and_passive_findings() -> None:
    host = HostObservation(
        fqdn="cdn.au.bank.in",
        sources=("bbot:crt",),
        records=(DnsRecord(name="cdn.au.bank.in", record_type="CNAME", value="x.incapdns.net"),),
    )
    edge = edge_findings(host, [], [], now=NOW)
    assert [(f.category.value, f.product, f.confidence) for f in edge] == [("waf", "Imperva", 0.90)]
    passive = passive_findings(
        [
            (
                "portal.au.bank.in",
                "cpe:/a:apache:tomcat:9.0.50",
                Evidence(source="bbot:internetdb", kind="t", value="v"),
            )
        ],
        [],
    )
    assert (passive[0].product, passive[0].version, passive[0].confidence) == (
        "Apache Tomcat",
        "9.0.50",
        0.60,
    )


def test_merge_keeps_strongest_witness_and_all_evidence() -> None:
    header = header_findings(
        lab_capture("netbanking.labbank.local", {"server": "nginx/1.24.0"}), now=NOW
    )
    banner = passive_findings(
        [
            (
                "netbanking.labbank.local",
                "nginx/1.24.0",
                Evidence(source="bbot:internetdb", kind="t", value="v"),
            )
        ],
        [],
    )
    # Passive "nginx/1.24.0" is a different product string; normalise to the same identity.
    banner = [b.model_copy(update={"product": "nginx", "version": "1.24.0"}) for b in banner]
    (merged,) = merge([*banner, *header])
    assert merged.confidence == 0.90
    assert merged.category is TechCategory.EDGE_SERVER
    assert merged.source_layer == "http_header_versioned+passive_banner"
    assert {e.source for e in merged.evidence} == {"lab_fetch", "bbot:internetdb"}

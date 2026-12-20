"""Phase 3 snapshot rows: evidence and confidence on every row, human-readable names only."""

from __future__ import annotations

import uuid
from typing import cast

import pytest
from neo4j import AsyncDriver

from adapters.base import ApiProtocol, AssetRecord
from adapters.mode_a_sim import SimCsvAssetAdapter
from db.models import TechDetection
from db.neo4j_repo import Neo4jRepository
from intel.models import (
    ApiInventoryItem,
    Attribution,
    AttributionSignal,
    DnsSecurity,
    Evidence,
    InfraProfile,
    IpProfile,
    SignalKind,
    TechCategory,
    TechFinding,
    TlsCertificate,
)
from intel.persistence import (
    _technology_matches_advisory,
    api_rows,
    asset_rows,
    evidence_json,
    tech_rows,
)
from tests.unit.adapter_fixtures import build, make_context
from tests.unit.test_neo4j_repo import RecordingDriver

RUN = uuid.UUID("00000000-0000-0000-0000-0000000000aa")
EV = Evidence(
    source="dns", kind="registered_domain", value="portal.au.bank.in is within au.bank.in"
)


@pytest.fixture
async def cmdb() -> list[AssetRecord]:
    return await build(
        SimCsvAssetAdapter, "sim_csv://sim/data/cmdb_assets.csv", make_context()
    ).collect()


def shadow_profile() -> tuple[InfraProfile, Attribution]:
    profile = InfraProfile(
        fqdn="portal.au.bank.in",
        ips=(IpProfile(address="198.51.100.20", version=4),),
        cdn="Cloudflare",
        dns_security=DnsSecurity(spf="v=spf1 -all"),
        certificates=(TlsCertificate(issuer="Example CA", source="urlscan:page"),),
        evidence=(Evidence(source="bbot", kind="tag", value="cdn-cloudflare"),),
    )
    attribution = Attribution(
        fqdn="portal.au.bank.in",
        in_cmdb=False,
        is_shadow=True,
        confidence=0.95,
        signals=(AttributionSignal(kind=SignalKind.REGISTERED_DOMAIN, weight=0.95, evidence=EV),),
    )
    return profile, attribution


async def test_asset_rows_include_shadow_and_unseen_cmdb_assets(cmdb: list[AssetRecord]) -> None:
    profile, attribution = shadow_profile()
    rows = {r.fqdn: r for r in asset_rows(RUN, [profile], [attribution], cmdb)}
    portal = rows["portal.au.bank.in"]
    assert portal.is_shadow
    assert portal.attribution_source == "registered_domain"
    assert portal.attribution_confidence == 0.95
    assert portal.infra["cdn"] == "Cloudflare"
    assert {e["kind"] for e in portal.evidence["items"]} == {"tag", "registered_domain"}
    assert len(portal.raw_hash) == 64
    # CMDB assets not seen externally are still snapshotted, attributed to the CMDB.
    core = rows["corebanking.labbank.local"]
    assert not core.is_shadow
    assert core.attribution_source == "cmdb"
    assert core.environment == "Prod"
    assert core.internet_facing is False
    assert len(rows) == 1 + len(cmdb)


def test_tech_rows_keep_retire_hint() -> None:
    finding = TechFinding(
        fqdn="netbanking.labbank.local",
        category=TechCategory.JS_LIBRARY,
        product="jquery",
        version="1.12.4",
        confidence=0.85,
        source_layer="js_library_content",
        evidence=(EV,),
        vulnerable_hint={"cve": ["CVE-2020-11022"]},
    )
    (row,) = tech_rows(RUN, [finding])
    assert row.category == "js_library"
    assert row.evidence["vulnerable_hint"] == {"cve": ["CVE-2020-11022"]}
    assert row.evidence["items"][0]["source"] == "dns"


def test_advisory_product_matching_includes_technology_version() -> None:
    technology = TechDetection(
        run_id=RUN,
        asset_fqdn="gateway.labbank.local",
        category="server",
        product="Example Gateway",
        version="1",
        confidence=0.9,
        source_layer="header",
        evidence={"items": []},
    )

    assert _technology_matches_advisory(technology, {"example gateway 1"})
    assert not _technology_matches_advisory(technology, {"example gateway 2"})


def test_api_rows_have_name_confidence_evidence() -> None:
    item = ApiInventoryItem(
        name="Undocumented GET /payments/v2/debug/ledger/{id}",
        asset_fqdn="payments.labbank.local",
        protocol=ApiProtocol.REST,
        base_path="/payments/v2/debug/ledger/{id}",
        exposure="internet",
        is_documented=False,
        is_shadow=True,
        confidence=0.97,
        evidence=(EV,),
    )
    (row,) = api_rows(RUN, [item])
    assert row.name.startswith("Undocumented")  # type: ignore[union-attr]
    assert row.confidence == 0.97
    assert row.is_shadow
    assert row.evidence == evidence_json([EV])


def test_evidence_json_has_no_internal_ids() -> None:
    payload = evidence_json([EV])
    assert "id" not in payload["items"][0]
    assert str(RUN) not in str(payload)


async def test_graph_writes_edge_properties() -> None:
    driver = RecordingDriver()
    repo = Neo4jRepository(cast(AsyncDriver, driver))
    await repo.set_asset_edge(
        run_id="r",
        fqdn="Portal.AU.bank.in.",
        cdn="Cloudflare",
        waf=None,
        cloud_provider=None,
        dns_security={"spf": "v=spf1 -all"},
        tls_issuer="Example CA",
        tls_not_after=None,
    )
    query, params = driver.log[-1]
    assert "a.cdn = $cdn" in query
    assert params["fqdn"] == "portal.au.bank.in"
    assert params["dns_security"] == '{"spf":"v=spf1 -all"}'

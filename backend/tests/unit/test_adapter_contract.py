"""Adapter contract: source URIs, DTO invariants, registry and partial migration."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest

from adapters import mode_a_sim, mode_b_live
from adapters.base import (
    AdapterError,
    AdapterErrorCode,
    ApiProtocol,
    AssetRecord,
    Feed,
    Provenance,
    RawApiSpec,
    SourceKind,
    SourceUri,
    SpecFormat,
    TrafficEvent,
)
from adapters.registry import (
    FEED_ENV_VARS,
    REGISTRY,
    AdapterSet,
    adapter_for,
    adapter_runtime,
    build_adapter_set,
    schemes_for,
)
from app.config import Settings
from tests.unit.adapter_fixtures import SIM, make_context, spec_files

PROV = Provenance(
    adapter="t",
    source_kind=SourceKind.SIM,
    source="t://x",
    fetched_at=datetime(2026, 12, 1, tzinfo=UTC),
    confidence=1.0,
)

# ----------------------------------------------------------------------------- SourceUri


@pytest.mark.parametrize(
    ("raw", "scheme", "target", "query"),
    [
        ("sim_csv://sim/data/cmdb_assets.csv", "sim_csv", "sim/data/cmdb_assets.csv", {}),
        (
            "servicenow://bank.service-now.com?table=cmdb_ci_server",
            "servicenow",
            "bank.service-now.com",
            {"table": "cmdb_ci_server"},
        ),
        (
            "oidc_enterprise://https://sso.bank.internal/realms/bank",
            "oidc_enterprise",
            "https://sso.bank.internal/realms/bank",
            {},
        ),
        ("cloudlist:///etc/praman/providers.yaml", "cloudlist", "/etc/praman/providers.yaml", {}),
        ("SIM_WAF://sim/logs/waf_access.jsonl", "sim_waf", "sim/logs/waf_access.jsonl", {}),
    ],
)
def test_source_uri_parsing(raw: str, scheme: str, target: str, query: dict[str, str]) -> None:
    uri = SourceUri.parse(raw)
    assert (uri.scheme, uri.target, dict(uri.query)) == (scheme, target, query)


@pytest.mark.parametrize(
    "raw",
    [
        "servicenow://admin:hunter2@bank.service-now.com",
        "oidc_enterprise://https://user:pw@sso.bank.internal/realms/bank",
        "waf_stream://siem.bank.internal/export?token=abc",
        "netbox://netbox.bank.internal?api_key=abc",
        "kong://kong.bank.internal?password=x",
    ],
)
def test_credentials_in_uri_rejected(raw: str) -> None:
    with pytest.raises(AdapterError) as exc:
        SourceUri.parse(raw)
    assert exc.value.code is AdapterErrorCode.CREDENTIALS_IN_URI


@pytest.mark.parametrize("raw", ["", "no-scheme", "://x", "bad scheme://x", "sim_csv://"])
def test_malformed_uri_rejected(raw: str) -> None:
    with pytest.raises(AdapterError) as exc:
        SourceUri.parse(raw)
    assert exc.value.code is AdapterErrorCode.INVALID_SOURCE_URI


def test_https_url_refuses_plain_http() -> None:
    uri = SourceUri.parse("oidc_enterprise://http://sso.bank.internal")
    with pytest.raises(AdapterError) as exc:
        uri.https_url(adapter="oidc_enterprise")
    assert exc.value.code is AdapterErrorCode.INSECURE_TRANSPORT


def test_field_map_overrides_and_rejects_unknown_fields() -> None:
    uri = SourceUri.parse("servicenow://x.service-now.com?map.fqdn=u_dns_name")
    assert uri.field_map({"fqdn": "fqdn", "ip_address": "ip"})["fqdn"] == "u_dns_name"
    bad = SourceUri.parse("servicenow://x.service-now.com?map.nope=x")
    with pytest.raises(AdapterError):
        bad.field_map({"fqdn": "fqdn"})


# ----------------------------------------------------------------------------- DTOs


def test_dtos_are_frozen_and_reject_unknown_fields() -> None:
    asset = AssetRecord(provenance=PROV, external_id="1", fqdn="A.LabBank.Local.")
    assert asset.fqdn == "a.labbank.local"
    with pytest.raises(Exception, match="frozen"):
        asset.fqdn = "x"  # type: ignore[misc]
    with pytest.raises(Exception, match="xtra"):
        AssetRecord.model_validate(
            {"provenance": PROV, "external_id": "1", "fqdn": "a", "unexpected": True}
        )


def test_asset_contract_view_ignores_source_identity() -> None:
    a = AssetRecord(provenance=PROV, external_id="CI1", fqdn="a.labbank.local")
    b = AssetRecord(
        provenance=PROV.model_copy(update={"source_kind": SourceKind.LIVE}),
        external_id="9f1c0000",
        fqdn="a.labbank.local",
    )
    assert a.contract_view() == b.contract_view()


def test_spec_contract_uses_hash_not_bytes() -> None:
    spec = RawApiSpec(
        provenance=PROV,
        name="x",
        asset_fqdn="a.labbank.local",
        protocol=ApiProtocol.REST,
        spec_format=SpecFormat.OPENAPI_JSON,
        base_path="v1/",
        content=b"{}",
        source_ref="x.json",
    )
    view = spec.contract_view()
    assert "content" not in view
    assert view["sha256"] == spec.sha256
    assert view["base_path"] == "/v1"
    json.dumps(view)  # contract views are JSON-serialisable


def test_traffic_contract_is_request_identity_only() -> None:
    event = TrafficEvent(
        provenance=PROV,
        observed_at=datetime(2026, 12, 1, 5, 30, tzinfo=UTC),
        host="Payments.labbank.local:443",
        method="get",
        path="/payments/v2/health",
        status=200,
        user_agent="x",
    )
    assert event.contract_view() == {
        "observed_at": "2026-12-01T05:30:00Z",
        "host": "payments.labbank.local",
        "method": "GET",
        "path": "/payments/v2/health",
        "status": 200,
    }


def test_invalid_ip_rejected() -> None:
    with pytest.raises(ValueError, match="IP"):
        AssetRecord(provenance=PROV, external_id="1", fqdn="a", ip_address="999.1.1.1")


# ----------------------------------------------------------------------------- registry


def test_registry_has_six_sim_and_eleven_live_schemes() -> None:
    assert len(mode_a_sim.MODE_A_ADAPTERS) == 6
    assert len(mode_b_live.MODE_B_ADAPTERS) == 11
    assert len(REGISTRY) == 17
    for feed in Feed:
        kinds = {REGISTRY[s].source_kind for s in schemes_for(feed)}
        assert kinds == {SourceKind.SIM, SourceKind.LIVE}, feed
    assert set(FEED_ENV_VARS) == set(Feed)


def test_unknown_scheme_lists_alternatives() -> None:
    with pytest.raises(AdapterError) as exc:
        adapter_for(Feed.SBOM, "ftp://x", make_context())
    assert exc.value.code is AdapterErrorCode.UNSUPPORTED_SOURCE
    assert "cicd_webhook" in exc.value.message


def test_scheme_for_wrong_feed_rejected() -> None:
    with pytest.raises(AdapterError) as exc:
        adapter_for(Feed.ASSET_INVENTORY, "sim_waf://sim/logs/waf_access.jsonl", make_context())
    assert exc.value.code is AdapterErrorCode.WRONG_FEED


MODE_B_ENV = {
    "ASSET_INVENTORY_SOURCE": "servicenow://bank.service-now.com?table=cmdb_ci_server",
    "API_SPEC_SOURCE": "kong://kong-admin.bank.internal:8444?workspace=default",
    "TRAFFIC_TELEMETRY_SOURCE": "hubble://hubble-relay.kube-system.svc:4245",
    "SBOM_SOURCE": "cicd_webhook://dtrack.bank.internal",
    "CLOUD_INVENTORY_SOURCE": "cloudlist:///etc/praman/cloudlist-providers.yaml",
    "AUTH_SSO_INTEGRATION": "oidc_enterprise://https://sso.bank.internal/realms/bank",
}


def test_default_settings_build_full_mode_a() -> None:
    adapters = build_adapter_set(Settings(), make_context())
    assert adapters.effective_mode == "A"
    assert all(kind is SourceKind.SIM for kind in adapters.mode_breakdown.values())


def test_env_only_switch_to_full_mode_b(monkeypatch: pytest.MonkeyPatch) -> None:
    for key, value in MODE_B_ENV.items():
        monkeypatch.setenv(key, value)
    adapters = build_adapter_set(Settings(), make_context())
    assert adapters.effective_mode == "B"
    assert type(adapters.asset_inventory) is mode_b_live.ServiceNowAssetAdapter
    assert type(adapters.api_specs) is mode_b_live.KongSpecAdapter
    assert type(adapters.traffic_telemetry) is mode_b_live.HubbleTrafficAdapter
    assert type(adapters.sboms) is mode_b_live.DependencyTrackSbomAdapter
    assert type(adapters.cloud_inventory) is mode_b_live.CloudlistAdapter
    assert type(adapters.identity_provider) is mode_b_live.OidcEnterpriseAdapter


async def _downstream_summary(adapters: AdapterSet) -> dict[str, Any]:
    """Stand-in for Phase 3 consumers: only ever touches the contract."""
    assets = await adapters.asset_inventory.collect()
    specs = await adapters.api_specs.collect()
    return {
        "assets": sorted(a.fqdn for a in assets),
        "documented_apis": sorted({(s.asset_fqdn, s.protocol.value) for s in specs}),
        "spec_hashes": sorted(s.sha256 for s in specs),
    }


def _kong_handler(request: httpx.Request) -> httpx.Response:
    assert request.headers["Kong-Admin-Token"] == "kong-test-token"
    data = [
        {"path": f"specs/{name}", "contents": content.decode()}
        for name, content in spec_files().items()
    ]
    return httpx.Response(200, json={"data": data, "next": None})


async def test_partial_migration_needs_no_downstream_change(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PRD edge case 5: API specs move to Kong while every other feed stays simulated."""
    async with adapter_runtime(Settings(), http=make_context().http) as mode_a:
        baseline = await _downstream_summary(mode_a)

    monkeypatch.setenv("API_SPEC_SOURCE", "kong://kong-admin.bank.internal:8444")
    monkeypatch.setenv("KONG_ADMIN_TOKEN", "kong-test-token")
    client = make_context(_kong_handler).http
    async with adapter_runtime(Settings(), http=client) as hybrid:
        assert hybrid.effective_mode == "hybrid"
        assert hybrid.mode_breakdown[Feed.API_SPECS] is SourceKind.LIVE
        assert hybrid.mode_breakdown[Feed.ASSET_INVENTORY] is SourceKind.SIM
        assert await _downstream_summary(hybrid) == baseline


async def test_health_reports_every_feed_without_raising() -> None:
    adapters = build_adapter_set(Settings(), make_context())
    report = await adapters.health()
    assert {h.feed for h in report} == set(Feed)
    by_feed = {h.feed: h for h in report}
    assert by_feed[Feed.ASSET_INVENTORY].ok
    # mock-oidc is not reachable in unit tests: reported as unhealthy, not raised.
    assert not by_feed[Feed.IDENTITY_PROVIDER].ok
    assert "UNAVAILABLE" in by_feed[Feed.IDENTITY_PROVIDER].detail


def test_sim_dir_is_repo_sim() -> None:
    assert (SIM / "specs" / "specs_index.yaml").is_file()

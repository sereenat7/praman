"""Mode A simulation adapters against the committed sim/ dataset."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from adapters.base import AdapterError, AdapterErrorCode, ApiProtocol, Environment, SpecFormat
from adapters.mode_a_sim import (
    OidcMockAdapter,
    SimCloudAdapter,
    SimCsvAssetAdapter,
    SimDirApiSpecAdapter,
    SimSbomAdapter,
    SimWafTrafficAdapter,
)
from tests.unit.adapter_fixtures import FIXED_NOW, build, make_context


async def test_cmdb_csv_rows_become_assets() -> None:
    assets = await build(
        SimCsvAssetAdapter, "sim_csv://sim/data/cmdb_assets.csv", make_context()
    ).collect()
    by_fqdn = {a.fqdn: a for a in assets}
    assert len(assets) == 10
    payments = by_fqdn["payments.labbank.local"]
    assert payments.ip_address == "172.29.0.11"
    assert payments.environment is Environment.PROD
    assert payments.application == "payments-service"
    assert payments.internet_facing is True
    assert by_fqdn["uat-netbanking.labbank.local"].environment is Environment.UAT
    assert by_fqdn["au.bank.in"].ip_address is None
    assert payments.provenance.fetched_at == FIXED_NOW
    assert payments.provenance.source_kind == "sim"


async def test_spec_directory_uses_index() -> None:
    specs = await build(SimDirApiSpecAdapter, "sim_dir://sim/specs/", make_context()).collect()
    by_proto = {s.protocol: s for s in specs}
    assert set(by_proto) == {ApiProtocol.REST, ApiProtocol.SOAP, ApiProtocol.GRAPHQL}
    assert by_proto[ApiProtocol.SOAP].spec_format is SpecFormat.WSDL
    assert by_proto[ApiProtocol.GRAPHQL].base_path == "/graphql"
    assert all(len(s.sha256) == 64 for s in specs)


async def test_waf_log_events() -> None:
    events = await build(
        SimWafTrafficAdapter, "sim_waf://sim/logs/waf_access.jsonl", make_context()
    ).collect()
    assert len(events) == 400
    assert all(e.observed_at.tzinfo is not None for e in events)
    assert all("?" not in e.path for e in events)
    assert any(e.query_present for e in events)
    assert {e.waf_action for e in events} <= {"allow", "block"}


async def test_sboms() -> None:
    sboms = await build(SimSbomAdapter, "sim_sbom://sim/sboms/", make_context()).collect()
    names = {s.project_name for s in sboms}
    assert names == {"payments-service", "netbanking-web", "corebanking-soap", "customer-graphql"}
    payments = next(s for s in sboms if s.project_name == "payments-service")
    log4j = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
    assert any(c.purl == log4j for c in payments.components)


async def test_cloud_inventory() -> None:
    resources = await build(
        SimCloudAdapter, "sim_cloud://sim/data/cloudlist.json", make_context()
    ).collect()
    assert {r.provider for r in resources} == {"aws", "gcp", "azure"}
    assert sum(r.public for r in resources) == 5


async def test_oidc_mock_discovery() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == "http://mock-oidc:8080/labbank/.well-known/openid-configuration"
        return httpx.Response(
            200,
            json={
                "issuer": "http://mock-oidc:8080/labbank",
                "authorization_endpoint": "http://mock-oidc:8080/labbank/authorize",
                "token_endpoint": "http://mock-oidc:8080/labbank/token",
                "jwks_uri": "http://mock-oidc:8080/labbank/jwks",
                "id_token_signing_alg_values_supported": ["RS256"],
            },
        )

    (config,) = await build(
        OidcMockAdapter, "oidc_mock://http://mock-oidc:8080/labbank", make_context(handler)
    ).collect()
    assert config.issuer == "http://mock-oidc:8080/labbank"
    assert config.id_token_signing_alg_values == ("RS256",)


@pytest.mark.parametrize(
    "uri",
    [
        "sim_csv://sim/../infra/target_policy.yml",
        "sim_csv:///etc/passwd",
        "sim_dir://backend/",
    ],
)
async def test_paths_outside_sim_rejected(uri: str) -> None:
    adapter_cls = SimDirApiSpecAdapter if uri.startswith("sim_dir") else SimCsvAssetAdapter
    with pytest.raises(AdapterError) as exc:
        await build(adapter_cls, uri, make_context()).collect()
    assert exc.value.code is AdapterErrorCode.PATH_OUTSIDE_SIM_ROOT


async def test_missing_sim_file_is_not_found_and_unhealthy() -> None:
    adapter = build(SimCsvAssetAdapter, "sim_csv://sim/data/absent.csv", make_context())
    with pytest.raises(AdapterError) as exc:
        await adapter.collect()
    assert exc.value.code is AdapterErrorCode.NOT_FOUND
    health = await adapter.health()
    assert health.ok is False
    assert "NOT_FOUND" in health.detail


async def test_malformed_csv_reports_missing_columns(tmp_path: Path) -> None:
    (tmp_path / "sim").mkdir()
    (tmp_path / "sim" / "bad.csv").write_text("fqdn\na.labbank.local\n", encoding="utf-8")
    adapter = build(SimCsvAssetAdapter, "sim_csv://sim/bad.csv", make_context(sim_root=tmp_path))
    with pytest.raises(AdapterError) as exc:
        await adapter.collect()
    assert exc.value.code is AdapterErrorCode.MALFORMED_PAYLOAD


async def test_malformed_waf_line_reports_line_number(tmp_path: Path) -> None:
    (tmp_path / "sim").mkdir()
    (tmp_path / "sim" / "waf.jsonl").write_text('{"ts": 1}\nnot-json\n', encoding="utf-8")
    adapter = build(
        SimWafTrafficAdapter, "sim_waf://sim/waf.jsonl", make_context(sim_root=tmp_path)
    )
    with pytest.raises(AdapterError, match="line 2"):
        await adapter.collect()

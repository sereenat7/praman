"""T2.2 API inventory and shadow detection against the Mode A simulation (PRD AC-3)."""

from __future__ import annotations

from typing import Any

import pytest
import yaml

from adapters.base import ApiProtocol, RawApiSpec, TrafficEvent
from adapters.mode_a_sim import SimDirApiSpecAdapter, SimWafTrafficAdapter
from intel.api_inventory import (
    EndpointRef,
    aggregate_traffic,
    build_har,
    build_inventory,
    classify_shadow_apis,
    documented_openapi,
    find_code_route,
    graphql_operations,
    is_malformed_path,
    mitmproxy2swagger_seed,
    openapi_operations,
    parse_openapi_diff,
    parse_semgrep_routes,
    path_shape,
    template_path,
    wsdl_operations,
)
from intel.confidence import SHADOW_API_BASE_CONFIDENCE, SHADOW_API_CODE_CONFIDENCE
from intel.models import ApiOperation
from tests.unit.adapter_fixtures import build, make_context

# What wsdl-reader-cli prints for sim/specs/wsdl/corebanking-account.wsdl.
WSDL_READER_OUTPUT: dict[str, Any] = {
    "services": [
        {
            "name": "AccountService",
            "address": "https://corebanking.labbank.local/corebanking/services/AccountService",
            "operations": [
                {"name": "GetAccountBalance", "soap_action": "urn:GetAccountBalance"},
                {"name": "GetCustomerProfile", "soap_action": "urn:GetCustomerProfile"},
            ],
        }
    ]
}

# openapi-diff --json for payments: the two real shadows plus a decoy the classifier
# must reject (never answered 2xx), proving it does not trust the diff blindly.
OPENAPI_DIFF_PAYMENTS: dict[str, Any] = {
    "newEndpoints": [
        {"pathUrl": "/payments/v2/internal/refund-override", "method": "POST", "summary": None},
        {"pathUrl": "/payments/v2/debug/ledger/{id}", "method": "GET", "summary": None},
        {"pathUrl": "/payments/v2/admin", "method": "GET", "summary": None},
    ],
    "missingEndpoints": [],
    "changedOperations": [],
}

SEMGREP_ROUTES: dict[str, Any] = {
    "results": [
        {
            "check_id": "praman.routes.python-decorator-route",
            "path": "sim/services/labbank/labbank_app.py",
            "start": {"line": 136},
            "extra": {
                "metavars": {
                    "$METHOD": {"abstract_content": "post"},
                    "$PATH": {"abstract_content": 'f"{base}/internal/refund-override"'},
                }
            },
        },
        {
            "check_id": "praman.routes.python-decorator-route",
            "path": "sim/services/labbank/labbank_app.py",
            "start": {"line": 140},
            "extra": {
                "metavars": {
                    "$METHOD": {"abstract_content": "get"},
                    "$PATH": {"abstract_content": 'f"{base}/debug/ledger/{{account_id}}"'},
                }
            },
        },
    ]
}


@pytest.fixture
async def specs() -> list[RawApiSpec]:
    return await build(SimDirApiSpecAdapter, "sim_dir://sim/specs/", make_context()).collect()


@pytest.fixture
async def traffic() -> list[TrafficEvent]:
    return await build(
        SimWafTrafficAdapter, "sim_waf://sim/logs/waf_access.jsonl", make_context()
    ).collect()


def documented_ops(specs: list[RawApiSpec]) -> list[ApiOperation]:
    ops: list[ApiOperation] = []
    for spec in specs:
        if spec.protocol is ApiProtocol.REST:
            ops += openapi_operations(spec)
        elif spec.protocol is ApiProtocol.GRAPHQL:
            ops += graphql_operations(spec)
        else:
            ops += wsdl_operations(spec, WSDL_READER_OUTPUT)
    return ops


# ----------------------------------------------------------------------------- templating


@pytest.mark.parametrize(
    ("raw", "templated"),
    [
        ("/payments/v2/debug/ledger/ACC123456", "/payments/v2/debug/ledger/{id}"),
        ("/payments/v2/transfers/TRF10438087/status", "/payments/v2/transfers/{id}/status"),
        ("/users/42/orders/7", "/users/{id}/orders/{id2}"),
        ("/objects/3f2b8c9e-1d2a-4b5c-9e8f-0a1b2c3d4e5f", "/objects/{id}"),
        ("/netbanking/v1/accounts?page=2", "/netbanking/v1/accounts"),
        ("/oauth2/token", "/oauth2/token"),
        ("/payments/v2/health", "/payments/v2/health"),
        ("/api/{id}/x", "/api/{id}/x"),
    ],
)
def test_template_path(raw: str, templated: str) -> None:
    assert template_path(raw) == templated


@pytest.mark.parametrize(
    "path",
    ["/netbanking/v1/accounts/../../etc/passwd", "/a/%2e%2e/b", "//double", "relative", "/a\\b"],
)
def test_malformed_paths(path: str) -> None:
    assert is_malformed_path(path)


def test_path_shape_ignores_parameter_names() -> None:
    assert (
        path_shape("/t/{transferId}/status")
        == path_shape("/t/{id}/status")
        == ("t", "{}", "status")
    )
    assert path_shape("/t/:id") == path_shape("/t/<int:id>") == ("t", "{}")


# ----------------------------------------------------------------------------- documented ops


async def test_documented_operations_from_all_three_spec_types(specs: list[RawApiSpec]) -> None:
    ops = documented_ops(specs)
    keys = {(o.host, o.method, o.path) for o in ops}
    assert ("payments.labbank.local", "GET", "/payments/v2/transfers/{transferId}") in keys
    assert ("netbanking.labbank.local", "GET", "/netbanking/v1/profile") in keys
    assert (
        "corebanking.labbank.local",
        "POST",
        "/corebanking/services/AccountService",
    ) in keys
    assert ("graphql.labbank.local", "POST", "/graphql") in keys
    gql = [o for o in ops if o.protocol is ApiProtocol.GRAPHQL and o.method == "POST"]
    assert all(o.operation_id and "." in o.operation_id for o in gql)
    soap = {o.operation_id for o in ops if o.protocol is ApiProtocol.SOAP}
    assert {"GetAccountBalance", "GetCustomerProfile", "wsdl"} <= soap


async def test_documented_openapi_merges_soap_operations(specs: list[RawApiSpec]) -> None:
    doc = documented_openapi("corebanking.labbank.local", documented_ops(specs))
    post = doc["paths"]["/corebanking/services/AccountService"]["post"]
    assert post["operationId"] == "GetAccountBalance|GetCustomerProfile"
    assert doc["servers"] == [{"url": "https://corebanking.labbank.local"}]


async def test_documented_openapi_declares_path_parameters(specs: list[RawApiSpec]) -> None:
    doc = documented_openapi("payments.labbank.local", documented_ops(specs))
    params = doc["paths"]["/payments/v2/transfers/{transferId}"]["get"]["parameters"]
    assert params == [
        {"name": "transferId", "in": "path", "required": True, "schema": {"type": "string"}}
    ]


def test_wsdl_reader_without_services_is_malformed() -> None:
    from adapters.base import AdapterError, Provenance, SourceKind, SpecFormat
    from tests.unit.adapter_fixtures import FIXED_NOW

    spec = RawApiSpec(
        provenance=Provenance(
            adapter="t", source_kind=SourceKind.SIM, source="t", fetched_at=FIXED_NOW, confidence=1
        ),
        name="X",
        asset_fqdn="x.labbank.local",
        protocol=ApiProtocol.SOAP,
        spec_format=SpecFormat.WSDL,
        base_path="/x",
        content=b"<x/>",
        source_ref="x.wsdl",
    )
    with pytest.raises(AdapterError, match="no services"):
        wsdl_operations(spec, {"services": []})


# ----------------------------------------------------------------------------- observed ops


async def test_traffic_aggregation_drops_blocked_and_malformed(
    specs: list[RawApiSpec], traffic: list[TrafficEvent]
) -> None:
    observed = aggregate_traffic(traffic, documented_ops(specs))
    paths = {(o.operation.host, o.operation.method, o.operation.path) for o in observed}
    assert not any(".." in p or p.endswith("/.env") or "wp-admin" in p for _, _, p in paths)
    # Concrete ids collapse onto the documented template text.
    assert ("payments.labbank.local", "GET", "/payments/v2/transfers/{transferId}") in paths
    ledger = next(o for o in observed if o.operation.path == "/payments/v2/debug/ledger/{id}")
    assert ledger.success_hits == ledger.hits == 20
    assert ledger.statuses == (200,)
    graphiql = next(o for o in observed if o.operation.path == "/graphiql")
    assert graphiql.success_hits == 0


async def test_har_contains_only_successful_requests(traffic: list[TrafficEvent]) -> None:
    har = build_har(traffic, host="payments.labbank.local")
    entries = har["log"]["entries"]
    assert entries
    assert all(200 <= e["response"]["status"] < 300 for e in entries)
    assert all(e["request"]["url"].startswith("https://payments.labbank.local/") for e in entries)
    assert not any("/admin" in e["request"]["url"] for e in entries)


async def test_mitmproxy2swagger_seed_lists_successful_templates(
    specs: list[RawApiSpec], traffic: list[TrafficEvent]
) -> None:
    observed = aggregate_traffic(traffic, documented_ops(specs))
    seed = yaml.safe_load(mitmproxy2swagger_seed("payments.labbank.local", observed))
    assert "/payments/v2/debug/ledger/{id}" in seed["x-path-templates"]
    assert "/payments/v2/admin" not in seed["x-path-templates"]
    assert not any(t.startswith("ignore:") for t in seed["x-path-templates"])


# ----------------------------------------------------------------------------- AC-3


async def test_ac3_exactly_two_shadow_apis(
    specs: list[RawApiSpec], traffic: list[TrafficEvent]
) -> None:
    documented = documented_ops(specs)
    observed = aggregate_traffic(traffic, documented)
    shadows = classify_shadow_apis(
        observed,
        documented,
        {"payments.labbank.local": parse_openapi_diff(OPENAPI_DIFF_PAYMENTS)},
        parse_semgrep_routes(SEMGREP_ROUTES),
    )
    assert sorted((s.method, s.path) for s in shadows) == [
        ("GET", "/payments/v2/debug/ledger/{id}"),
        ("POST", "/payments/v2/internal/refund-override"),
    ]
    for shadow in shadows:
        assert shadow.asset_fqdn == "payments.labbank.local"
        assert shadow.found_in_code
        assert shadow.confidence == SHADOW_API_CODE_CONFIDENCE
        assert {e.source for e in shadow.evidence} == {"traffic", "openapi-diff", "semgrep"}


async def test_shadow_needs_openapi_diff_agreement(
    specs: list[RawApiSpec], traffic: list[TrafficEvent]
) -> None:
    documented = documented_ops(specs)
    observed = aggregate_traffic(traffic, documented)
    assert classify_shadow_apis(observed, documented, {}) == []


async def test_shadow_without_code_route_has_base_confidence(
    specs: list[RawApiSpec], traffic: list[TrafficEvent]
) -> None:
    documented = documented_ops(specs)
    observed = aggregate_traffic(traffic, documented)
    shadows = classify_shadow_apis(
        observed, documented, {"payments.labbank.local": parse_openapi_diff(OPENAPI_DIFF_PAYMENTS)}
    )
    assert len(shadows) == 2
    assert {s.confidence for s in shadows} == {SHADOW_API_BASE_CONFIDENCE}


async def test_documented_endpoint_never_shadow_even_if_diff_says_new(
    specs: list[RawApiSpec], traffic: list[TrafficEvent]
) -> None:
    documented = documented_ops(specs)
    observed = aggregate_traffic(traffic, documented)
    bogus = [EndpointRef("GET", "/payments/v2/health")]
    assert classify_shadow_apis(observed, documented, {"payments.labbank.local": bogus}) == []


async def test_inventory_rows(specs: list[RawApiSpec], traffic: list[TrafficEvent]) -> None:
    documented = documented_ops(specs)
    observed = aggregate_traffic(traffic, documented)
    shadows = classify_shadow_apis(
        observed, documented, {"payments.labbank.local": parse_openapi_diff(OPENAPI_DIFF_PAYMENTS)}
    )
    items = build_inventory(specs, documented, observed, shadows)
    assert len(items) == 6
    documented_items = [i for i in items if i.is_documented]
    assert {i.protocol for i in documented_items} == {
        ApiProtocol.REST,
        ApiProtocol.SOAP,
        ApiProtocol.GRAPHQL,
    }
    assert all(i.exposure == "internet" and i.evidence for i in items)
    shadow_items = [i for i in items if i.is_shadow]
    assert len(shadow_items) == 2
    assert all(i.auth_type == "credential presented" for i in shadow_items)


# ----------------------------------------------------------------------------- tool parsers


def test_openapi_diff_without_new_endpoints() -> None:
    assert parse_openapi_diff({"missingEndpoints": []}) == []


def test_semgrep_route_parsing_strips_interpolated_prefix() -> None:
    routes = parse_semgrep_routes(SEMGREP_ROUTES)
    assert routes[0].method == "POST"
    assert routes[0].path == "/internal/refund-override"
    assert routes[0].prefix_unknown
    assert routes[1].path == "/debug/ledger/{account_id}"
    assert routes[1].shape == ("debug", "ledger", "{}")


@pytest.mark.parametrize(
    ("route_path", "method", "expected"),
    [
        ("/internal/refund-override", "POST", True),
        ("/internal/refund-override", "GET", False),
        ("/other", "POST", False),
    ],
)
def test_find_code_route_suffix_match(route_path: str, method: str, expected: bool) -> None:
    report = {
        "results": [
            {
                "check_id": "r",
                "path": "app.py",
                "start": {"line": 1},
                "extra": {
                    "metavars": {
                        "$METHOD": {"abstract_content": method},
                        "$PATH": {"abstract_content": f'f"{{base}}{route_path}"'},
                    }
                },
            }
        ]
    }
    op = ApiOperation(
        host="payments.labbank.local",
        protocol=ApiProtocol.REST,
        method="POST",
        path="/payments/v2/internal/refund-override",
    )
    assert (find_code_route(op, parse_semgrep_routes(report)) is not None) is expected

"""Mode B live adapters: each upstream format, re-encoded from the sim dataset, must yield
the same contract DTOs as the Mode A adapter for that feed."""

from __future__ import annotations

import base64
import json
import shutil
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from adapters.base import (
    AdapterCredentials,
    AdapterError,
    AdapterErrorCode,
    AdapterRecord,
    ApiProtocol,
    CommandResult,
)
from adapters.mode_a_sim import (
    SimCloudAdapter,
    SimCsvAssetAdapter,
    SimDirApiSpecAdapter,
    SimSbomAdapter,
    SimWafTrafficAdapter,
)
from adapters.mode_b_live import (
    ApigeeSpecAdapter,
    CloudlistAdapter,
    DependencyTrackSbomAdapter,
    GitSpecAdapter,
    HubbleTrafficAdapter,
    KongSpecAdapter,
    NetBoxAssetAdapter,
    OidcEnterpriseAdapter,
    PixieTrafficAdapter,
    ServiceNowAssetAdapter,
    WafStreamTrafficAdapter,
)
from adapters.normalize import parse_timestamp
from tests.unit.adapter_fixtures import (
    SIM,
    FakeRunner,
    build,
    cmdb_rows,
    make_context,
    ok,
    spec_files,
    views,
    waf_rows,
)


async def _mode_a(cls: type[Any], uri: str) -> list[AdapterRecord]:
    records: list[AdapterRecord] = await build(cls, uri, make_context()).collect()
    return records


async def _sim_specs_without_graphql() -> list[AdapterRecord]:
    return [
        s
        for s in await _mode_a(SimDirApiSpecAdapter, "sim_dir://sim/specs/")
        if s.contract_view()["protocol"] != ApiProtocol.GRAPHQL
    ]


def _params(request: httpx.Request) -> dict[str, str]:
    return {k: v[0] for k, v in parse_qs(urlsplit(str(request.url)).query).items()}


# =========================================================================== asset inventory


def _servicenow_row(row: Mapping[str, str], index: int) -> dict[str, Any]:
    return {
        "sys_id": f"{index:032x}",
        "fqdn": row["fqdn"],
        "ip_address": row["ip_address"],
        "u_application": row["application"],
        "business_unit": {"display_value": row["business_unit"]},
        "support_group": row["owner_group"],
        "environment": {"Prod": "Production"}.get(row["environment"], row["environment"]),
        "u_criticality": row["criticality"],
        "u_internet_facing": row["internet_facing"],
        "operational_status": row["lifecycle_status"],
    }


async def test_servicenow_matches_sim_cmdb_with_pagination(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(ServiceNowAssetAdapter, "page_size", 4)
    rows = [_servicenow_row(r, i) for i, r in enumerate(cmdb_rows())]
    offsets: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "bank.service-now.com"
        assert request.url.path == "/api/now/table/cmdb_ci_server"
        assert request.headers["Authorization"] == "Bearer sn-test-token"
        params = _params(request)
        assert params["sysparm_display_value"] == "true"
        offset = int(params["sysparm_offset"])
        offsets.append(offset)
        return httpx.Response(200, json={"result": rows[offset : offset + 4]})

    live = await build(
        ServiceNowAssetAdapter,
        "servicenow://bank.service-now.com?table=cmdb_ci_server",
        make_context(handler),
    ).collect()
    assert offsets == [0, 4, 8]
    sim = await _mode_a(SimCsvAssetAdapter, "sim_csv://sim/data/cmdb_assets.csv")
    assert views(live) == views(sim)


async def test_netbox_matches_sim_cmdb_for_addressed_assets() -> None:
    addressed = [r for r in cmdb_rows() if r["ip_address"]]
    results = [
        {
            "id": i,
            "address": f"{r['ip_address']}/16",
            "dns_name": r["fqdn"],
            "tenant": {"id": 1, "name": r["business_unit"]},
            "status": {"value": "active", "label": "Active"},
            "custom_fields": {
                "application": r["application"],
                "owner_group": r["owner_group"],
                "environment": r["environment"].lower(),
                "criticality": r["criticality"],
                "internet_facing": r["internet_facing"] == "true",
                "lifecycle_status": r["lifecycle_status"],
            },
        }
        for i, r in enumerate(addressed, start=1)
    ]
    pages = [results[:5], results[5:]]

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["Authorization"] == "Token nb-test-token"
        page = int(_params(request).get("page", "0"))
        nxt = "https://netbox.bank.internal/api/ipam/ip-addresses/?page=1" if page == 0 else None
        return httpx.Response(200, json={"results": pages[page], "next": nxt})

    live = await build(
        NetBoxAssetAdapter, "netbox://netbox.bank.internal", make_context(handler)
    ).collect()
    sim = [
        r
        for r in await _mode_a(SimCsvAssetAdapter, "sim_csv://sim/data/cmdb_assets.csv")
        if r.contract_view()["ip_address"]
    ]
    assert views(live) == views(sim)


async def test_netbox_refuses_cross_origin_pagination() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"results": [], "next": "https://evil.example/api/"})

    adapter = build(NetBoxAssetAdapter, "netbox://netbox.bank.internal", make_context(handler))
    with pytest.raises(AdapterError, match="different origin"):
        await adapter.collect()


# =========================================================================== API specs


def _kong_files(include_index: bool) -> list[dict[str, str]]:
    return [
        {"path": f"specs/{name}", "contents": content.decode()}
        for name, content in spec_files().items()
        if include_index or name != "specs_index.yaml"
    ]


async def test_kong_with_index_matches_sim_specs() -> None:
    files = _kong_files(include_index=True)

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/default/files"
        assert request.headers["Kong-Admin-Token"] == "kong-test-token"
        if "offset" in _params(request):
            return httpx.Response(200, json={"data": files[3:], "next": None})
        return httpx.Response(200, json={"data": files[:3], "next": "/default/files?offset=p2"})

    live = await build(
        KongSpecAdapter,
        "kong://kong-admin.bank.internal:8444?workspace=default",
        make_context(handler),
    ).collect()
    assert views(live) == views(await _mode_a(SimDirApiSpecAdapter, "sim_dir://sim/specs/"))


async def test_kong_without_index_derives_rest_and_soap_and_skips_graphql() -> None:
    files = _kong_files(include_index=False)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"data": files, "next": None})

    live = await build(
        KongSpecAdapter, "kong://kong.bank.internal", make_context(handler)
    ).collect()
    assert views(live) == views(await _sim_specs_without_graphql())


def _apigee_handler(files: Mapping[str, bytes]) -> Callable[[httpx.Request], httpx.Response]:
    parent = "projects/labbank/locations/asia-south1"
    names = list(files)

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["Authorization"] == "Bearer apigee-test-token"
        path = request.url.path.removeprefix("/v1/")
        if path == f"{parent}/apis":
            if _params(request).get("pageToken") == "p2":
                return httpx.Response(200, json={"apis": [{"name": f"{parent}/apis/b"}]})
            return httpx.Response(
                200, json={"apis": [{"name": f"{parent}/apis/a"}], "nextPageToken": "p2"}
            )
        if path.endswith("/versions"):
            return httpx.Response(200, json={"versions": [{"name": f"{path[:-9]}/versions/v1"}]})
        if path.endswith("/specs"):
            api = path.split("/apis/")[1][0]
            chosen = names[::2] if api == "a" else names[1::2]
            specs = [
                {"name": f"{path}/s{names.index(n)}", "displayName": Path(n).name} for n in chosen
            ]
            return httpx.Response(200, json={"specs": specs})
        if path.endswith(":contents"):
            index = int(path.rsplit("/s", 1)[1].removesuffix(":contents"))
            encoded = base64.b64encode(files[names[index]]).decode()
            return httpx.Response(200, json={"contents": encoded, "mimeType": "text/plain"})
        return httpx.Response(404)

    return handler


async def test_apigee_api_hub_matches_sim_rest_and_soap() -> None:
    files = {n: c for n, c in spec_files().items() if n != "specs_index.yaml"}
    live = await build(
        ApigeeSpecAdapter,
        "apigee://projects/labbank/locations/asia-south1",
        make_context(_apigee_handler(files)),
    ).collect()
    assert views(live) == views(await _sim_specs_without_graphql())


async def test_apigee_rejects_malformed_parent() -> None:
    adapter = build(ApigeeSpecAdapter, "apigee://projects/../etc", make_context())
    with pytest.raises(AdapterError) as exc:
        await adapter.collect()
    assert exc.value.code is AdapterErrorCode.INVALID_SOURCE_URI


async def test_git_clone_matches_sim_specs_and_keeps_token_off_argv() -> None:
    def respond(argv: Sequence[str], env: Mapping[str, str] | None) -> CommandResult:
        if argv[1] == "clone":
            shutil.copytree(SIM / "specs", Path(argv[-1]) / "specs")
        return ok()

    runner = FakeRunner(respond)
    live = await build(
        GitSpecAdapter,
        "git://git.bank.internal/platform/api-specs.git?ref=release/2026.12&dir=specs",
        make_context(runner=runner),
    ).collect()
    assert views(live) == views(await _mode_a(SimDirApiSpecAdapter, "sim_dir://sim/specs/"))
    argv, env = runner.calls[0]
    assert argv[:2] == ["git", "clone"]
    assert "https://git.bank.internal/platform/api-specs.git" in argv
    assert "release/2026.12" in argv
    assert not any("git-test-token" in arg for arg in argv)
    assert env["GIT_CONFIG_VALUE_0"] == "Authorization: Bearer git-test-token"
    assert env["GIT_TERMINAL_PROMPT"] == "0"
    assert not Path(argv[-1]).parent.exists()  # temporary checkout cleaned up


@pytest.mark.parametrize("ref", ["--upload-pack=touch", "-x", "main;rm", "a b"])
async def test_git_rejects_option_injection_in_ref(ref: str) -> None:
    adapter = build(GitSpecAdapter, f"git://git.bank.internal/r.git?ref={ref}", make_context())
    with pytest.raises(AdapterError) as exc:
        await adapter.collect()
    assert exc.value.code is AdapterErrorCode.INVALID_SOURCE_URI


async def test_git_failure_surfaces_command_failed() -> None:
    runner = FakeRunner(lambda argv, env: CommandResult(128, b"", b"fatal: repository not found\n"))
    adapter = build(GitSpecAdapter, "git://git.bank.internal/r.git", make_context(runner=runner))
    with pytest.raises(AdapterError, match="repository not found") as exc:
        await adapter.collect()
    assert exc.value.code is AdapterErrorCode.COMMAND_FAILED


# =========================================================================== traffic


async def test_waf_stream_matches_sim_log() -> None:
    body = (SIM / "logs" / "waf_access.jsonl").read_bytes()

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["Authorization"] == "Bearer waf-test-token"
        assert request.url.params["since"] == "2026-12-01T00:00:00Z"
        return httpx.Response(200, content=body, headers={"Content-Type": "application/x-ndjson"})

    live = await build(
        WafStreamTrafficAdapter,
        "waf_stream://siem.bank.internal/export/waf.ndjson?since=2026-12-01T00:00:00Z",
        make_context(handler),
    ).collect()
    sim = await _mode_a(SimWafTrafficAdapter, "sim_waf://sim/logs/waf_access.jsonl")
    assert len(live) == 400
    assert views(live) == views(sim)


async def test_waf_stream_vendor_field_mapping() -> None:
    row = waf_rows()[0]
    vendor = {
        "EdgeStartTimestamp": row["ts"],
        "ClientRequestHost": row["host"],
        "ClientRequestMethod": row["method"],
        "ClientRequestURI": row["uri"],
        "EdgeResponseStatus": row["status"],
        "ClientIP": row["client_ip"],
    }

    def handler(request: httpx.Request) -> httpx.Response:
        assert "map." not in str(request.url)
        return httpx.Response(200, content=json.dumps(vendor).encode() + b"\n")

    uri = (
        "waf_stream://logs.bank.internal/cf.ndjson?map.observed_at=EdgeStartTimestamp"
        "&map.host=ClientRequestHost&map.method=ClientRequestMethod&map.uri=ClientRequestURI"
        "&map.status=EdgeResponseStatus&map.client_ip=ClientIP"
    )
    (event,) = await build(WafStreamTrafficAdapter, uri, make_context(handler)).collect()
    sim = await _mode_a(SimWafTrafficAdapter, "sim_waf://sim/logs/waf_access.jsonl")
    assert event.contract_view() == sim[0].contract_view()


@pytest.mark.parametrize(
    ("status", "code"),
    [(401, AdapterErrorCode.UNAUTHORIZED), (503, AdapterErrorCode.UNAVAILABLE)],
)
async def test_waf_stream_errors_map_to_codes(status: int, code: AdapterErrorCode) -> None:
    adapter = build(
        WafStreamTrafficAdapter,
        "waf_stream://siem.bank.internal/x",
        make_context(lambda request: httpx.Response(status)),
    )
    with pytest.raises(AdapterError) as exc:
        await adapter.collect()
    assert exc.value.code is code


def _epoch_ns(iso: str) -> int:
    return int(parse_timestamp(iso).timestamp()) * 1_000_000_000


async def test_pixie_matches_sim_traffic() -> None:
    sample = waf_rows()[:50]
    lines = [json.dumps({"_tableName_": "summary", "count": 50})]
    for row in sample:
        lines.append(
            json.dumps(
                {
                    "time_": _epoch_ns(row["ts"]),
                    "req_method": row["method"],
                    "req_path": row["uri"],
                    "resp_status": row["status"],
                    "remote_addr": row["client_ip"],
                    "req_headers": json.dumps({"Host": row["host"], "User-Agent": row["ua"]}),
                }
            )
        )
    runner = FakeRunner(lambda argv, env: ok("\n".join(lines)))
    live = await build(
        PixieTrafficAdapter,
        "pixie://3f7a2c1e-cluster?start=-30m&namespace=payments",
        make_context(runner=runner),
    ).collect()
    sim = await _mode_a(SimWafTrafficAdapter, "sim_waf://sim/logs/waf_access.jsonl")
    assert views(live) == views(sim[:50])
    argv, env = runner.calls[0]
    assert argv[:3] == ["px", "run", "px/http_data"]
    assert "--namespace" in argv
    assert env["PX_API_KEY"] == "px-test-key"
    assert "px-test-key" not in " ".join(argv)


async def test_hubble_matches_sim_traffic_and_skips_requests() -> None:
    lines = []
    for row in waf_rows()[:50]:
        url = f"http://{row['host']}{row['uri']}"
        request_flow = {"time": row["ts"], "l7": {"type": "REQUEST", "http": {"url": url}}}
        response_flow = {
            "time": row["ts"],
            "IP": {"source": "10.0.0.5", "destination": row["client_ip"]},
            "l7": {
                "type": "RESPONSE",
                "http": {
                    "code": row["status"],
                    "method": row["method"],
                    "url": url,
                    "headers": [{"key": "User-Agent", "value": row["ua"]}],
                },
            },
        }
        lines += [json.dumps({"flow": request_flow}), json.dumps({"flow": response_flow})]
    runner = FakeRunner(lambda argv, env: ok("\n".join(lines)))
    live = await build(
        HubbleTrafficAdapter,
        "hubble://hubble-relay.kube-system.svc:4245?since=30m&tls=true&tls_server_name=relay.hubble",
        make_context(runner=runner),
    ).collect()
    sim = await _mode_a(SimWafTrafficAdapter, "sim_waf://sim/logs/waf_access.jsonl")
    assert views(live) == views(sim[:50])
    argv, _ = runner.calls[0]
    assert argv[:2] == ["hubble", "observe"]
    assert "--tls" in argv
    assert argv[argv.index("--since") + 1] == "30m"


@pytest.mark.parametrize(
    "uri",
    [
        "hubble://relay;rm:4245",
        "hubble://relay:4245?since=forever",
        "pixie://cluster?script=../../evil",
        "pixie://bad cluster",
    ],
)
async def test_cli_adapters_validate_arguments(uri: str) -> None:
    cls = HubbleTrafficAdapter if uri.startswith("hubble") else PixieTrafficAdapter
    with pytest.raises(AdapterError) as exc:
        await build(cls, uri, make_context()).collect()
    assert exc.value.code is AdapterErrorCode.INVALID_SOURCE_URI


# =========================================================================== SBOMs


async def test_dependency_track_export_matches_sim_sboms() -> None:
    boms: dict[str, bytes] = {}
    projects: list[dict[str, Any]] = []
    for index, path in enumerate(sorted((SIM / "sboms").glob("*.cdx.json"))):
        document = json.loads(path.read_bytes())
        uuid = f"00000000-0000-4000-8000-{index:012d}"
        component = document["metadata"]["component"]
        projects.append({"uuid": uuid, "name": component["name"], "version": component["version"]})
        # Dependency-Track re-exports with its own serial number and metadata.
        document["serialNumber"] = f"urn:uuid:{uuid}"
        document["metadata"] = {"component": {"name": component["name"]}}
        boms[uuid] = json.dumps(document).encode()
    projects.append({"uuid": "00000000-0000-4000-8000-999999999999", "name": "x", "active": False})

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["X-Api-Key"] == "dt-test-key"
        if request.url.path == "/api/v1/project":
            return httpx.Response(200, json=projects)
        assert _params(request) == {"format": "json", "variant": "inventory"}
        return httpx.Response(200, content=boms[request.url.path.rsplit("/", 1)[1]])

    live = await build(
        DependencyTrackSbomAdapter, "cicd_webhook://dtrack.bank.internal", make_context(handler)
    ).collect()
    assert views(live) == views(await _mode_a(SimSbomAdapter, "sim_sbom://sim/sboms/"))


async def test_dependency_track_tag_filter_uses_tag_endpoint() -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.path)
        return httpx.Response(200, json=[])

    await build(
        DependencyTrackSbomAdapter,
        "cicd_webhook://dtrack.bank.internal?tag=praman",
        make_context(handler),
    ).collect()
    assert seen == ["/api/v1/project/tag/praman"]


# =========================================================================== cloud


async def test_cloudlist_matches_sim_cloud_inventory(tmp_path: Path) -> None:
    config = tmp_path / "providers.yaml"
    config.write_text("- provider: aws\n  id: labbank-prod\n", encoding="utf-8")
    output = (SIM / "data" / "cloudlist.json").read_bytes()
    runner = FakeRunner(lambda argv, env: ok(output))
    live = await build(
        CloudlistAdapter,
        f"cloudlist://{config}?providers=aws,gcp,azure",
        make_context(runner=runner),
    ).collect()
    sim = await _mode_a(SimCloudAdapter, "sim_cloud://sim/data/cloudlist.json")
    assert views(live) == views(sim)
    argv, _ = runner.calls[0]
    assert argv == ["cloudlist", "-pc", str(config), "-json", "-silent", "-p", "aws,gcp,azure"]


async def test_cloudlist_requires_absolute_config() -> None:
    with pytest.raises(AdapterError) as exc:
        await build(CloudlistAdapter, "cloudlist://relative.yaml", make_context()).collect()
    assert exc.value.code is AdapterErrorCode.INVALID_SOURCE_URI


# =========================================================================== identity


async def test_oidc_enterprise_parses_discovery() -> None:
    document = {
        "issuer": "https://sso.bank.internal/realms/bank",
        "authorization_endpoint": "https://sso.bank.internal/realms/bank/auth",
        "token_endpoint": "https://sso.bank.internal/realms/bank/token",
        "jwks_uri": "https://sso.bank.internal/realms/bank/certs",
        "scopes_supported": ["openid", "profile"],
    }

    def handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url).endswith("/realms/bank/.well-known/openid-configuration")
        return httpx.Response(200, json=document)

    (config,) = await build(
        OidcEnterpriseAdapter,
        "oidc_enterprise://https://sso.bank.internal/realms/bank",
        make_context(handler),
    ).collect()
    assert config.scopes_supported == ("openid", "profile")


# =========================================================================== cross-cutting


LIVE_SECRET_ADAPTERS = [
    (ServiceNowAssetAdapter, "servicenow://bank.service-now.com", "SERVICENOW_TOKEN"),
    (NetBoxAssetAdapter, "netbox://netbox.bank.internal", "NETBOX_TOKEN"),
    (KongSpecAdapter, "kong://kong.bank.internal", "KONG_ADMIN_TOKEN"),
    (ApigeeSpecAdapter, "apigee://projects/p/locations/l", "APIGEE_ACCESS_TOKEN"),
    (WafStreamTrafficAdapter, "waf_stream://siem.bank.internal/x", "WAF_STREAM_TOKEN"),
    (DependencyTrackSbomAdapter, "cicd_webhook://dtrack.bank.internal", "DTRACK_API_KEY"),
    (GitSpecAdapter, "git://git.bank.internal/r.git", "GIT_SPECS_TOKEN"),
    (PixieTrafficAdapter, "pixie://cluster-1", "PX_API_KEY"),
]


@pytest.mark.parametrize(("cls", "uri", "env_var"), LIVE_SECRET_ADAPTERS)
async def test_missing_credentials_named_in_error(cls: type[Any], uri: str, env_var: str) -> None:
    adapter = build(cls, uri, make_context(credentials=AdapterCredentials()))
    with pytest.raises(AdapterError) as exc:
        await adapter.collect()
    assert exc.value.code is AdapterErrorCode.MISSING_CREDENTIALS
    assert env_var in exc.value.message
    assert not (await adapter.health()).ok


@pytest.mark.parametrize(
    ("cls", "uri"),
    [
        (ServiceNowAssetAdapter, "servicenow://http://bank.service-now.com"),
        (NetBoxAssetAdapter, "netbox://http://netbox.bank.internal"),
        (KongSpecAdapter, "kong://http://kong.bank.internal"),
        (DependencyTrackSbomAdapter, "cicd_webhook://http://dtrack.bank.internal"),
        (WafStreamTrafficAdapter, "waf_stream://http://siem.bank.internal/x"),
        (GitSpecAdapter, "git://http://git.bank.internal/r.git"),
        (ApigeeSpecAdapter, "apigee://projects/p/locations/l?endpoint=http://hub.internal"),
        (OidcEnterpriseAdapter, "oidc_enterprise://http://sso.bank.internal"),
    ],
)
async def test_live_adapters_refuse_plain_http(cls: type[Any], uri: str) -> None:
    with pytest.raises(AdapterError) as exc:
        await build(cls, uri, make_context()).collect()
    assert exc.value.code is AdapterErrorCode.INSECURE_TRANSPORT


async def test_transport_failure_is_retryable_and_hides_secrets() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    adapter = build(
        ServiceNowAssetAdapter, "servicenow://bank.service-now.com", make_context(handler)
    )
    with pytest.raises(AdapterError) as exc:
        await adapter.collect()
    assert exc.value.code is AdapterErrorCode.UNAVAILABLE
    assert exc.value.retryable
    assert "sn-test-token" not in str(exc.value)

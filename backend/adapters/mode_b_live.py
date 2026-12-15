"""Mode B adapters: live bank systems, selected purely by ``*_SOURCE`` URI scheme.

Every adapter requires HTTPS (or a local CLI), takes credentials only from
:class:`adapters.base.AdapterCredentials`, and emits the same DTOs as Mode A
through the shared parsers in :mod:`adapters.normalize`.

====================  =====================================================================
Scheme                Upstream
====================  =====================================================================
``servicenow``        ServiceNow Table API (``/api/now/table/<table>``)
``netbox``            NetBox IPAM (``/api/ipam/ip-addresses/``)
``kong``              Kong Gateway Admin API Dev Portal files (``/<workspace>/files``)
``apigee``            Apigee API hub (``apihub.googleapis.com/v1/projects/*/locations/*``)
``git``               Git repository holding specs + ``specs_index.yaml`` (shallow clone)
``waf_stream``        HTTPS NDJSON export of WAF access logs
``pixie``             Pixie ``px run px/http_data`` (eBPF HTTP traces)
``hubble``            Cilium Hubble ``hubble observe --protocol http`` (L7 flows)
``cicd_webhook``      Dependency-Track v5 BOM export (CI pipelines push SBOMs there)
``cloudlist``         ProjectDiscovery ``cloudlist -json`` with a provider config file
``oidc_enterprise``   Enterprise SSO OIDC discovery document
====================  =====================================================================
"""

from __future__ import annotations

import asyncio
import base64
import json
import mimetypes
import os
import re
import shutil
import tempfile
from collections.abc import AsyncIterator, Mapping, Sequence
from pathlib import Path, PurePosixPath
from typing import Any, ClassVar
from urllib.parse import quote, urlsplit

from adapters.base import (
    AdapterClass,
    AdapterErrorCode,
    AdapterRecord,
    AssetRecord,
    BaseAdapter,
    CloudResource,
    CommandResult,
    Feed,
    IdentityProviderConfig,
    RawApiSpec,
    SbomDocument,
    SourceKind,
    TrafficEvent,
    log,
)
from adapters.http import get_json, request, same_origin_next, stream_lines
from adapters.normalize import (
    WAF_DEFAULT_MAP,
    asset_from_row,
    cloud_from_cloudlist,
    idp_from_discovery,
    json_lines,
    lookup,
    parse_timestamp,
    sbom_from_cyclonedx,
    specs_from_directory,
    specs_from_files,
    split_uri,
    text_value,
    traffic_from_waf,
)

_IDENTIFIER = re.compile(r"^[A-Za-z0-9_.:-]+$")
_GIT_REF = re.compile(r"^[A-Za-z0-9._/-]+$")
_DURATION = re.compile(r"^-?\d+[smhd]$")
_UUID = re.compile(r"^[0-9a-fA-F-]{36}$")


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}", "Accept": "application/json"}


class _LiveAdapter[RecordT: AdapterRecord](BaseAdapter[RecordT]):
    source_kind: ClassVar[SourceKind] = SourceKind.LIVE

    def query_param(self, name: str, default: str, pattern: re.Pattern[str]) -> str:
        value = self.source.query.get(name, default)
        if not pattern.fullmatch(value) or (value.startswith("-") and pattern is not _DURATION):
            raise self.error(AdapterErrorCode.INVALID_SOURCE_URI, f"invalid {name}={value!r}")
        return value

    def cli_env(self, extra: Mapping[str, str] | None = None) -> dict[str, str]:
        """Minimal environment for CLIs: no inherited secrets beyond what is passed."""
        env = {
            "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
            "HOME": os.environ.get("HOME", tempfile.gettempdir()),
            "LANG": "C.UTF-8",
        }
        env.update(extra or {})
        return env

    async def run_cli(self, argv: Sequence[str], env: Mapping[str, str]) -> CommandResult:
        result = await self.context.runner.run(
            argv, env=env, timeout_seconds=self.context.command_timeout
        )
        if result.returncode != 0:
            tail = result.stderr.decode("utf-8", "replace").strip().splitlines()[-1:] or [""]
            raise self.error(
                AdapterErrorCode.COMMAND_FAILED,
                f"{argv[0]} exited {result.returncode}: {tail[0][:300]}",
            )
        return result


# =========================================================================== asset inventory

SERVICENOW_DEFAULT_MAP: dict[str, str] = {
    "external_id": "sys_id",
    "fqdn": "fqdn",
    "ip_address": "ip_address",
    "application": "u_application",
    "business_unit": "business_unit",
    "owner_group": "support_group",
    "environment": "environment",
    "criticality": "u_criticality",
    "internet_facing": "u_internet_facing",
    "lifecycle_status": "operational_status",
}


class ServiceNowAssetAdapter(_LiveAdapter[AssetRecord]):
    """``servicenow://<instance>.service-now.com?table=cmdb_ci_server[&query=...]``.

    Field names are overridable per bank with ``&map.<field>=<column>``.
    Auth: ``SERVICENOW_TOKEN`` (OAuth bearer).
    """

    feed = Feed.ASSET_INVENTORY
    scheme = "servicenow"
    confidence = 0.90
    page_size: ClassVar[int] = 500

    def _url(self) -> str:
        table = self.query_param("table", "cmdb_ci_server", re.compile(r"^[a-z0-9_]+$"))
        return self.source.https_url(adapter=self.scheme, path=f"/api/now/table/{table}")

    def _headers(self) -> dict[str, str]:
        return _bearer(
            self.require_secret(self.context.credentials.servicenow_token, "SERVICENOW_TOKEN")
        )

    async def records(self) -> AsyncIterator[AssetRecord]:
        mapping = self.source.field_map(SERVICENOW_DEFAULT_MAP)
        fields = sorted({column.split(".")[0] for column in mapping.values()})
        url, headers, offset = self._url(), self._headers(), 0
        while True:
            params: dict[str, str | int] = {
                "sysparm_fields": ",".join(fields),
                "sysparm_display_value": "true",
                "sysparm_exclude_reference_link": "true",
                "sysparm_limit": self.page_size,
                "sysparm_offset": offset,
            }
            if self.source.query.get("query"):
                params["sysparm_query"] = self.source.query["query"]
            payload = await get_json(
                self.context.http, url, adapter=self.scheme, headers=headers, params=params
            )
            rows = payload.get("result") if isinstance(payload, dict) else None
            if not isinstance(rows, list):
                raise self.error(AdapterErrorCode.MALFORMED_PAYLOAD, "missing 'result' list")
            provenance = self.provenance()
            for row in rows:
                if isinstance(row, dict):
                    record = asset_from_row(row, mapping, provenance, adapter=self.scheme)
                    if record is not None:
                        yield record
            if len(rows) < self.page_size:
                return
            offset += self.page_size

    async def probe(self) -> str:
        await get_json(
            self.context.http,
            self._url(),
            adapter=self.scheme,
            headers=self._headers(),
            params={"sysparm_limit": 1, "sysparm_fields": "sys_id"},
        )
        return "Table API reachable"


NETBOX_DEFAULT_MAP: dict[str, str] = {
    "external_id": "id",
    "fqdn": "dns_name",
    "ip_address": "address",
    "application": "custom_fields.application",
    "business_unit": "tenant.name",
    "owner_group": "custom_fields.owner_group",
    "environment": "custom_fields.environment",
    "criticality": "custom_fields.criticality",
    "internet_facing": "custom_fields.internet_facing",
    "lifecycle_status": "custom_fields.lifecycle_status",
}


class NetBoxAssetAdapter(_LiveAdapter[AssetRecord]):
    """``netbox://netbox.bank.internal[?tag=praman]`` — IP addresses with a DNS name.

    Auth: ``NETBOX_TOKEN``. Ownership data comes from NetBox custom fields.
    """

    feed = Feed.ASSET_INVENTORY
    scheme = "netbox"
    confidence = 0.85

    def _headers(self) -> dict[str, str]:
        token = self.require_secret(self.context.credentials.netbox_token, "NETBOX_TOKEN")
        return {"Authorization": f"Token {token}", "Accept": "application/json"}

    async def records(self) -> AsyncIterator[AssetRecord]:
        mapping = self.source.field_map(NETBOX_DEFAULT_MAP)
        url: str | None = self.source.https_url(adapter=self.scheme, path="/api/ipam/ip-addresses/")
        params: dict[str, str | int] | None = {"limit": 500, "dns_name__empty": "false"}
        if params is not None and self.source.query.get("tag"):
            params["tag"] = self.query_param("tag", "", _IDENTIFIER)
        headers = self._headers()
        while url:
            payload = await get_json(
                self.context.http, url, adapter=self.scheme, headers=headers, params=params
            )
            if not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
                raise self.error(AdapterErrorCode.MALFORMED_PAYLOAD, "missing 'results' list")
            provenance = self.provenance()
            for row in payload["results"]:
                if isinstance(row, dict):
                    record = asset_from_row(row, mapping, provenance, adapter=self.scheme)
                    if record is not None:
                        yield record
            url = same_origin_next(url, text_value(payload.get("next")), adapter=self.scheme)
            params = None  # the next link already carries the query

    async def probe(self) -> str:
        await get_json(
            self.context.http,
            self.source.https_url(adapter=self.scheme, path="/api/status/"),
            adapter=self.scheme,
            headers=self._headers(),
        )
        return "NetBox API reachable"


# =========================================================================== API specs


def _log_skipped(adapter: str, skipped: list[str]) -> None:
    if skipped:
        log.warning(
            "adapter.specs_skipped",
            adapter=adapter,
            reason="no specs_index.yaml entry; GraphQL SDL has no endpoint metadata",
            files=skipped,
        )


class KongSpecAdapter(_LiveAdapter[RawApiSpec]):
    """``kong://kong-admin.bank.internal:8444?workspace=default&prefix=specs/``.

    Reads OpenAPI/WSDL/GraphQL files from the Kong Gateway (Enterprise) Admin
    API ``/files`` collection. Auth: ``KONG_ADMIN_TOKEN``.
    """

    feed = Feed.API_SPECS
    scheme = "kong"
    confidence = 1.0

    def _headers(self) -> dict[str, str]:
        token = self.require_secret(self.context.credentials.kong_admin_token, "KONG_ADMIN_TOKEN")
        return {"Kong-Admin-Token": token, "Accept": "application/json"}

    def _files_url(self) -> str:
        workspace = self.query_param("workspace", "default", _IDENTIFIER)
        return self.source.https_url(adapter=self.scheme, path=f"/{workspace}/files")

    async def records(self) -> AsyncIterator[RawApiSpec]:
        prefix = self.source.query.get("prefix", "specs/")
        headers = self._headers()
        url: str | None = self._files_url()
        params: dict[str, str | int] | None = {"size": 1000}
        files: dict[str, bytes] = {}
        while url:
            payload = await get_json(
                self.context.http, url, adapter=self.scheme, headers=headers, params=params
            )
            if not isinstance(payload, dict) or not isinstance(payload.get("data"), list):
                raise self.error(AdapterErrorCode.MALFORMED_PAYLOAD, "missing 'data' list")
            for item in payload["data"]:
                path = text_value(item.get("path")) if isinstance(item, dict) else None
                if path and path.startswith(prefix) and isinstance(item.get("contents"), str):
                    files[path] = item["contents"].encode("utf-8")
            url = same_origin_next(url, text_value(payload.get("next")), adapter=self.scheme)
            params = None
        specs, skipped = specs_from_files(files, self.provenance(), adapter=self.scheme)
        _log_skipped(self.scheme, skipped)
        for spec in specs:
            yield spec

    async def probe(self) -> str:
        await get_json(
            self.context.http,
            self._files_url(),
            adapter=self.scheme,
            headers=self._headers(),
            params={"size": 1},
        )
        return "Kong Admin API files reachable"


_MIME_SUFFIX = {
    "application/json": ".json",
    "application/yaml": ".yaml",
    "application/x-yaml": ".yaml",
    "text/yaml": ".yaml",
    "application/wsdl+xml": ".wsdl",
    "application/xml": ".wsdl",
    "text/xml": ".wsdl",
    "application/graphql": ".graphql",
}


class ApigeeSpecAdapter(_LiveAdapter[RawApiSpec]):
    """``apigee://projects/<project>/locations/<location>[?endpoint=https://...]``.

    Walks Apigee API hub ``apis -> versions -> specs`` and downloads each
    spec's ``:contents``. Auth: ``APIGEE_ACCESS_TOKEN`` (short-lived OAuth token
    minted by the worker's workload identity).
    """

    feed = Feed.API_SPECS
    scheme = "apigee"
    confidence = 1.0
    _PARENT: ClassVar[re.Pattern[str]] = re.compile(r"^projects/[a-z0-9-]+/locations/[a-z0-9-]+$")

    def _endpoint(self) -> str:
        endpoint = self.source.query.get("endpoint", "https://apihub.googleapis.com").rstrip("/")
        if urlsplit(endpoint).scheme != "https":
            raise self.error(AdapterErrorCode.INSECURE_TRANSPORT, "API hub endpoint must be HTTPS")
        return endpoint

    def _parent(self) -> str:
        parent = self.source.target.strip("/")
        if not self._PARENT.fullmatch(parent):
            raise self.error(
                AdapterErrorCode.INVALID_SOURCE_URI,
                "expected apigee://projects/<project>/locations/<location>",
            )
        return parent

    def _headers(self) -> dict[str, str]:
        return _bearer(
            self.require_secret(self.context.credentials.apigee_access_token, "APIGEE_ACCESS_TOKEN")
        )

    async def _list(self, resource: str, key: str) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        token = ""
        while True:
            params: dict[str, str | int] = {"pageSize": 100}
            if token:
                params["pageToken"] = token
            payload = await get_json(
                self.context.http,
                f"{self._endpoint()}/v1/{resource}",
                adapter=self.scheme,
                headers=self._headers(),
                params=params,
            )
            if not isinstance(payload, dict):
                raise self.error(AdapterErrorCode.MALFORMED_PAYLOAD, f"{key} listing not an object")
            items.extend(i for i in payload.get(key, []) if isinstance(i, dict) and i.get("name"))
            token = str(payload.get("nextPageToken") or "")
            if not token:
                return items

    @staticmethod
    def _filename(spec: Mapping[str, Any], mime_type: str) -> str:
        for candidate in (spec.get("sourceUri"), spec.get("displayName")):
            name = PurePosixPath(str(candidate or "")).name
            if PurePosixPath(name).suffix:
                return name
        base = PurePosixPath(str(spec["name"])).name
        suffix = _MIME_SUFFIX.get(mime_type.split(";")[0].strip()) or (
            mimetypes.guess_extension(mime_type) or ".txt"
        )
        return f"{base}{suffix}"

    async def records(self) -> AsyncIterator[RawApiSpec]:
        files: dict[str, bytes] = {}
        for api in await self._list(f"{self._parent()}/apis", "apis"):
            for version in await self._list(f"{api['name']}/versions", "versions"):
                for spec in await self._list(f"{version['name']}/specs", "specs"):
                    payload = await get_json(
                        self.context.http,
                        f"{self._endpoint()}/v1/{spec['name']}:contents",
                        adapter=self.scheme,
                        headers=self._headers(),
                    )
                    if not isinstance(payload, dict) or "contents" not in payload:
                        raise self.error(
                            AdapterErrorCode.MALFORMED_PAYLOAD, "spec without contents"
                        )
                    try:
                        content = base64.b64decode(str(payload["contents"]), validate=True)
                    except ValueError as exc:
                        raise self.error(
                            AdapterErrorCode.MALFORMED_PAYLOAD, "spec contents not base64"
                        ) from exc
                    files[self._filename(spec, str(payload.get("mimeType", "")))] = content
        specs, skipped = specs_from_files(files, self.provenance(), adapter=self.scheme)
        _log_skipped(self.scheme, skipped)
        for item in specs:
            yield item

    async def probe(self) -> str:
        await get_json(
            self.context.http,
            f"{self._endpoint()}/v1/{self._parent()}/apis",
            adapter=self.scheme,
            headers=self._headers(),
            params={"pageSize": 1},
        )
        return "API hub reachable"


class GitSpecAdapter(_LiveAdapter[RawApiSpec]):
    """``git://git.bank.internal/platform/api-specs.git?ref=main&dir=specs``.

    Shallow-clones over HTTPS (``GIT_SPECS_TOKEN`` sent as a bearer header via
    ``GIT_CONFIG_*`` env, never on the command line) and reads the same
    ``specs_index.yaml`` layout as ``sim/specs``.
    """

    feed = Feed.API_SPECS
    scheme = "git"
    confidence = 1.0

    def _repo_url(self) -> str:
        return self.source.https_url(adapter=self.scheme)

    def _git_env(self) -> dict[str, str]:
        token = self.require_secret(self.context.credentials.git_specs_token, "GIT_SPECS_TOKEN")
        return self.cli_env(
            {
                "GIT_TERMINAL_PROMPT": "0",
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_COUNT": "1",
                "GIT_CONFIG_KEY_0": "http.extraHeader",
                "GIT_CONFIG_VALUE_0": f"Authorization: Bearer {token}",
            }
        )

    def _subdir(self) -> str:
        directory = self.source.query.get("dir", "specs").strip("/")
        if ".." in PurePosixPath(directory).parts or directory.startswith("-"):
            raise self.error(AdapterErrorCode.INVALID_SOURCE_URI, f"invalid dir={directory!r}")
        return directory

    async def records(self) -> AsyncIterator[RawApiSpec]:
        ref = self.query_param("ref", "main", _GIT_REF)
        subdir = self._subdir()
        workdir = Path(await asyncio.to_thread(tempfile.mkdtemp, prefix="praman-specs-"))
        try:
            checkout = workdir / "repo"
            await self.run_cli(
                [
                    "git",
                    "clone",
                    "--depth",
                    "1",
                    "--single-branch",
                    "--no-tags",
                    "--branch",
                    ref,
                    "--",
                    self._repo_url(),
                    str(checkout),
                ],
                self._git_env(),
            )
            specs = await asyncio.to_thread(
                specs_from_directory, checkout / subdir, self.provenance(), adapter=self.scheme
            )
        finally:
            await asyncio.to_thread(shutil.rmtree, workdir, True)
        for spec in specs:
            yield spec

    async def probe(self) -> str:
        ref = self.query_param("ref", "main", _GIT_REF)
        result = await self.run_cli(
            ["git", "ls-remote", "--heads", "--", self._repo_url(), ref], self._git_env()
        )
        if not result.stdout.strip():
            raise self.error(AdapterErrorCode.NOT_FOUND, f"branch {ref!r} not found")
        return f"branch {ref} present"


# =========================================================================== traffic telemetry


class WafStreamTrafficAdapter(_LiveAdapter[TrafficEvent]):
    """``waf_stream://siem.bank.internal/export/waf.ndjson``.

    HTTPS NDJSON export of WAF access logs in the sim log layout; vendor field
    names are remapped with ``&map.<field>=<key>`` (dotted keys allowed).
    Auth: ``WAF_STREAM_TOKEN``.
    """

    feed = Feed.TRAFFIC_TELEMETRY
    scheme = "waf_stream"
    confidence = 0.95

    def _headers(self) -> dict[str, str]:
        token = self.require_secret(self.context.credentials.waf_stream_token, "WAF_STREAM_TOKEN")
        return {**_bearer(token), "Accept": "application/x-ndjson"}

    def _url(self) -> str:
        url = self.source.https_url(adapter=self.scheme)
        passthrough = {k: v for k, v in self.source.query.items() if not k.startswith("map.")}
        if passthrough:
            url += "?" + "&".join(f"{quote(k)}={quote(v)}" for k, v in passthrough.items())
        return url

    async def records(self) -> AsyncIterator[TrafficEvent]:
        mapping = self.source.field_map(WAF_DEFAULT_MAP)
        provenance = self.provenance()
        async for line in stream_lines(
            self.context.http, self._url(), adapter=self.scheme, headers=self._headers()
        ):
            for row in json_lines(line, adapter=self.scheme):
                yield traffic_from_waf(row, mapping, provenance, adapter=self.scheme)

    async def probe(self) -> str:
        await request(
            self.context.http,
            "GET",
            self.source.https_url(adapter=self.scheme),
            adapter=self.scheme,
            headers={**self._headers(), "Range": "bytes=0-0"},
        )
        return "WAF export reachable"


def _header_value(headers: object, name: str) -> str | None:
    if isinstance(headers, str):
        try:
            headers = json.loads(headers)
        except json.JSONDecodeError:
            return None
    if isinstance(headers, Mapping):
        for key, value in headers.items():
            if str(key).lower() == name.lower():
                return text_value(value)
    if isinstance(headers, list):  # Hubble: [{"key": "...", "value": "..."}]
        for item in headers:
            if isinstance(item, Mapping) and str(item.get("key", "")).lower() == name.lower():
                return text_value(item.get("value"))
    return None


class PixieTrafficAdapter(_LiveAdapter[TrafficEvent]):
    """``pixie://<cluster-id>?script=px/http_data&start=-15m[&namespace=payments]``.

    Runs the Pixie CLI (``px``) and reads its JSON rows. Auth: ``PX_API_KEY``.
    """

    feed = Feed.TRAFFIC_TELEMETRY
    scheme = "pixie"
    confidence = 0.95

    def _argv(self) -> list[str]:
        cluster = self.source.target.strip("/")
        if not _IDENTIFIER.fullmatch(cluster):
            raise self.error(AdapterErrorCode.INVALID_SOURCE_URI, "expected pixie://<cluster-id>")
        script = self.query_param("script", "px/http_data", re.compile(r"^px/[a-z0-9_]+$"))
        start = self.query_param("start", "-15m", _DURATION)
        argv = ["px", "run", script, "-c", cluster, "-o", "json", "--", "--start_time", start]
        if self.source.query.get("namespace"):
            argv += ["--namespace", self.query_param("namespace", "", _IDENTIFIER)]
        return argv

    def _env(self) -> dict[str, str]:
        key = self.require_secret(self.context.credentials.pixie_api_key, "PX_API_KEY")
        return self.cli_env({"PX_API_KEY": key})

    async def records(self) -> AsyncIterator[TrafficEvent]:
        result = await self.run_cli(self._argv(), self._env())
        provenance = self.provenance()
        for row in json_lines(result.stdout, adapter=self.scheme):
            if "req_method" not in row:
                continue  # summary / non-HTTP tables
            host = _header_value(row.get("req_headers"), "host")
            if not host:
                continue
            path, query_present = split_uri(str(row.get("req_path") or "/"))
            try:
                yield TrafficEvent(
                    provenance=provenance,
                    observed_at=parse_timestamp(row["time_"]),
                    host=host,
                    method=str(row["req_method"]),
                    path=path,
                    query_present=query_present,
                    status=int(row["resp_status"]),
                    client_ip=text_value(row.get("remote_addr")),
                    user_agent=_header_value(row.get("req_headers"), "user-agent"),
                    auth_present=_header_value(row.get("req_headers"), "authorization") is not None,
                )
            except (KeyError, ValueError, TypeError) as exc:
                raise self.error(
                    AdapterErrorCode.MALFORMED_PAYLOAD, f"bad Pixie row: {exc}"
                ) from exc

    async def probe(self) -> str:
        await self.run_cli(["px", "version"], self._env())
        return "px CLI available"


class HubbleTrafficAdapter(_LiveAdapter[TrafficEvent]):
    """``hubble://hubble-relay.kube-system.svc:4245?since=15m[&tls=true&tls_server_name=...]``.

    Runs ``hubble observe`` against Hubble Relay and keeps L7 HTTP RESPONSE flows.
    """

    feed = Feed.TRAFFIC_TELEMETRY
    scheme = "hubble"
    confidence = 0.95

    def _argv(self) -> list[str]:
        server = self.source.target.strip("/")
        if not re.fullmatch(r"[A-Za-z0-9.-]+:\d{1,5}", server):
            raise self.error(AdapterErrorCode.INVALID_SOURCE_URI, "expected hubble://<host>:<port>")
        since = self.query_param("since", "15m", _DURATION)
        argv = [
            "hubble", "observe", "--server", server, "--protocol", "http",
            "--type", "l7", "--since", since, "-o", "jsonpb",
        ]  # fmt: skip
        if self.source.query.get("tls", "false").lower() == "true":
            argv.append("--tls")
            if self.source.query.get("tls_server_name"):
                name = self.query_param("tls_server_name", "", _IDENTIFIER)
                argv += ["--tls-server-name", name]
        return argv

    async def records(self) -> AsyncIterator[TrafficEvent]:
        result = await self.run_cli(self._argv(), self.cli_env())
        provenance = self.provenance()
        for row in json_lines(result.stdout, adapter=self.scheme):
            flow = row.get("flow", row)
            if not isinstance(flow, Mapping):
                continue
            l7 = flow.get("l7")
            if not isinstance(l7, Mapping) or l7.get("type") != "RESPONSE":
                continue
            http = l7.get("http")
            if not isinstance(http, Mapping) or not http.get("url"):
                continue
            url = urlsplit(str(http["url"]))
            if not url.hostname:
                continue
            try:
                yield TrafficEvent(
                    provenance=provenance,
                    observed_at=parse_timestamp(flow["time"]),
                    host=url.hostname,
                    method=str(http["method"]),
                    path=url.path or "/",
                    query_present=bool(url.query),
                    status=int(http["code"]),
                    client_ip=text_value(lookup(flow, "IP.destination")),
                    user_agent=_header_value(http.get("headers"), "user-agent"),
                )
            except (KeyError, ValueError, TypeError) as exc:
                raise self.error(
                    AdapterErrorCode.MALFORMED_PAYLOAD, f"bad Hubble flow: {exc}"
                ) from exc

    async def probe(self) -> str:
        server = self.source.target.strip("/")
        await self.run_cli(["hubble", "status", "--server", server], self.cli_env())
        return "Hubble Relay reachable"


# =========================================================================== SBOMs


class DependencyTrackSbomAdapter(_LiveAdapter[SbomDocument]):
    """``cicd_webhook://dtrack.bank.internal[?tag=praman]``.

    CI pipelines (GitLab/Jenkins) push CycloneDX BOMs to Dependency-Track; this
    adapter exports the current BOM of each active project. Auth: ``DTRACK_API_KEY``.
    """

    feed = Feed.SBOM
    scheme = "cicd_webhook"
    confidence = 1.0
    page_size: ClassVar[int] = 100

    def _headers(self) -> dict[str, str]:
        key = self.require_secret(self.context.credentials.dtrack_api_key, "DTRACK_API_KEY")
        return {"X-Api-Key": key, "Accept": "application/json"}

    async def _projects(self) -> list[dict[str, Any]]:
        tag = self.source.query.get("tag")
        path = (
            f"/api/v1/project/tag/{quote(self.query_param('tag', '', _IDENTIFIER))}"
            if tag
            else "/api/v1/project"
        )
        url = self.source.https_url(adapter=self.scheme, path=path)
        projects: list[dict[str, Any]] = []
        page = 1
        while True:
            payload = await get_json(
                self.context.http,
                url,
                adapter=self.scheme,
                headers=self._headers(),
                params={"pageSize": self.page_size, "pageNumber": page, "excludeInactive": "true"},
            )
            if not isinstance(payload, list):
                raise self.error(AdapterErrorCode.MALFORMED_PAYLOAD, "project list not an array")
            projects.extend(p for p in payload if isinstance(p, dict) and p.get("active", True))
            if len(payload) < self.page_size:
                return projects
            page += 1

    async def records(self) -> AsyncIterator[SbomDocument]:
        for project in await self._projects():
            uuid = str(project.get("uuid", ""))
            if not _UUID.fullmatch(uuid):
                raise self.error(AdapterErrorCode.MALFORMED_PAYLOAD, "project without a valid uuid")
            response = await request(
                self.context.http,
                "GET",
                self.source.https_url(
                    adapter=self.scheme, path=f"/api/v1/bom/cyclonedx/project/{uuid}"
                ),
                adapter=self.scheme,
                headers=self._headers(),
                params={"format": "json", "variant": "inventory"},
            )
            yield sbom_from_cyclonedx(
                response.content,
                self.provenance(),
                adapter=self.scheme,
                project_name=text_value(project.get("name")),
                project_version=text_value(project.get("version")),
            )

    async def probe(self) -> str:
        payload = await get_json(
            self.context.http,
            self.source.https_url(adapter=self.scheme, path="/api/version"),
            adapter=self.scheme,
            headers=self._headers(),
        )
        version = payload.get("version") if isinstance(payload, dict) else None
        return f"Dependency-Track {version}"


# =========================================================================== cloud inventory


class CloudlistAdapter(_LiveAdapter[CloudResource]):
    """``cloudlist:///etc/praman/cloudlist-providers.yaml[?providers=aws,gcp]``.

    Provider credentials live in the cloudlist provider-config file (AWS IRSA,
    GCP Workload Identity, Azure managed identity), not in Praman.
    """

    feed = Feed.CLOUD_INVENTORY
    scheme = "cloudlist"
    confidence = 0.95

    def _config(self) -> Path:
        path = Path(self.source.target)
        if not path.is_absolute():
            raise self.error(
                AdapterErrorCode.INVALID_SOURCE_URI, "expected cloudlist:///<absolute config path>"
            )
        if not path.is_file():
            raise self.error(AdapterErrorCode.NOT_FOUND, f"provider config {path} not found")
        return path

    def _argv(self) -> list[str]:
        argv = ["cloudlist", "-pc", str(self._config()), "-json", "-silent"]
        if self.source.query.get("providers"):
            argv += ["-p", self.query_param("providers", "", re.compile(r"^[a-z0-9,]+$"))]
        return argv

    async def records(self) -> AsyncIterator[CloudResource]:
        result = await self.run_cli(self._argv(), self.cli_env())
        provenance = self.provenance()
        for row in json_lines(result.stdout, adapter=self.scheme):
            yield cloud_from_cloudlist(row, provenance, adapter=self.scheme)

    async def probe(self) -> str:
        self._config()
        await self.run_cli(["cloudlist", "-version"], self.cli_env())
        return "cloudlist available"


# =========================================================================== identity provider


class OidcEnterpriseAdapter(_LiveAdapter[IdentityProviderConfig]):
    """``oidc_enterprise://https://sso.bank.internal/realms/bank`` (HTTPS only)."""

    feed = Feed.IDENTITY_PROVIDER
    scheme = "oidc_enterprise"
    confidence = 1.0

    async def records(self) -> AsyncIterator[IdentityProviderConfig]:
        url = self.source.https_url(adapter=self.scheme, path="/.well-known/openid-configuration")
        document = await get_json(self.context.http, url, adapter=self.scheme)
        if not isinstance(document, dict):
            raise self.error(AdapterErrorCode.MALFORMED_PAYLOAD, "discovery document not an object")
        yield idp_from_discovery(document, self.provenance(), adapter=self.scheme)

    async def probe(self) -> str:
        async for config in self.records():
            return f"issuer {config.issuer}"
        raise self.error(AdapterErrorCode.MALFORMED_PAYLOAD, "no discovery document")


MODE_B_ADAPTERS: tuple[AdapterClass, ...] = (
    ServiceNowAssetAdapter,
    NetBoxAssetAdapter,
    KongSpecAdapter,
    ApigeeSpecAdapter,
    GitSpecAdapter,
    WafStreamTrafficAdapter,
    PixieTrafficAdapter,
    HubbleTrafficAdapter,
    DependencyTrackSbomAdapter,
    CloudlistAdapter,
    OidcEnterpriseAdapter,
)

"""T2.2 API inventory and shadow-API detection.

Pipeline (each step is a pure function here; the CLIs run in ``workers.activities_api``):

1. **Documented operations** from the API-spec feed: OpenAPI (parsed here),
   WSDL (``php-soap/wsdl-reader`` via ``wsdl-reader-cli``), GraphQL SDL
   (``graphql-core``). Rendered per host as an OpenAPI document.
2. **Observed operations** from the traffic feed (WAF / eBPF / Hubble):
   blocked and malformed requests are dropped, concrete paths are templated
   (``/ledger/ACC123456`` -> ``/ledger/{id}``) and aggregated with response
   statistics. Successful requests are written to a HAR file, which
   ``mitmproxy2swagger`` turns into an *observed* OpenAPI document.
3. ``openapi-diff documented observed`` lists endpoints present only at runtime.
4. **Shadow API** = an endpoint ``openapi-diff`` reports as new that also
   answered at least one 2xx and matches no documented operation
   structurally (the rule asserted by ``sim/scripts/generate_waf_logs.py``).
   Semgrep route rules over source code raise confidence when the route is
   also defined in code.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any

import yaml
from graphql import GraphQLError, build_schema

from adapters.base import AdapterError, AdapterErrorCode, ApiProtocol, RawApiSpec, TrafficEvent
from intel.confidence import SHADOW_API_BASE_CONFIDENCE, SHADOW_API_CODE_CONFIDENCE
from intel.models import (
    ApiInventoryItem,
    ApiOperation,
    Evidence,
    ObservedOperation,
    ShadowApiFinding,
)

HTTP_METHODS = ("get", "put", "post", "delete", "patch", "head", "options", "trace")

# --------------------------------------------------------------------------- path templating

_UUID = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
_ID_SEGMENT = re.compile(
    rf"""^(?:
        \d+                                   # numeric id
      | {_UUID}                               # uuid
      | [0-9a-fA-F]{{16,}}                    # long hex (hashes, object ids)
      | (?=(?:[^0-9]*[0-9]){{3}})[A-Za-z0-9_\-]{{6,}}   # mixed token with >= 3 digits
    )$""",
    re.VERBOSE,
)
_PARAM = re.compile(r"^\{[^{}/]*\}$|^:[A-Za-z_]\w*$|^<(?:\w+:)?\w+>$")


def is_param_segment(segment: str) -> bool:
    """``{id}``, ``:id`` (Express) or ``<int:id>`` (Flask)."""
    return bool(_PARAM.match(segment))


def is_malformed_path(path: str) -> bool:
    """Traversal or encoded traversal never describes a real endpoint."""
    lowered = path.lower()
    if not path.startswith("/") or "//" in path:
        return True
    if "%2e" in lowered or "%2f" in lowered or "\\" in path:
        return True
    return any(seg in {".", ".."} for seg in path.split("/"))


def template_path(path: str) -> str:
    """Replace identifier-like segments with ``{id}``, ``{id2}``... (query string dropped)."""
    bare = path.split("?", 1)[0].split("#", 1)[0]
    out: list[str] = []
    count = 0
    for segment in bare.split("/"):
        if segment and not is_param_segment(segment) and _ID_SEGMENT.match(segment):
            count += 1
            out.append("{id}" if count == 1 else f"{{id{count}}}")
        else:
            out.append(segment)
    templated = "/".join(out)
    return templated if templated.startswith("/") else "/" + templated


def path_shape(path: str) -> tuple[str, ...]:
    """Structural key: literal segments kept, any parameter becomes ``{}``."""
    segments = [s for s in path.split("?", 1)[0].strip("/").split("/") if s]
    return tuple("{}" if is_param_segment(s) else s for s in segments)


def join_path(base: str, path: str) -> str:
    joined = "/" + "/".join(p for p in (base.strip("/"), path.strip("/")) if p)
    return joined if joined != "" else "/"


# --------------------------------------------------------------------------- documented ops


def openapi_operations(spec: RawApiSpec) -> list[ApiOperation]:
    """Operations declared by an OpenAPI 3 / Swagger 2 document."""
    try:
        document = yaml.safe_load(spec.content)
    except yaml.YAMLError as exc:
        raise _malformed(spec, f"not valid YAML/JSON: {exc}") from exc
    if not isinstance(document, Mapping) or not isinstance(document.get("paths"), Mapping):
        raise _malformed(spec, "OpenAPI document has no 'paths' object")
    ops: list[ApiOperation] = []
    for raw_path, item in document["paths"].items():
        if not isinstance(item, Mapping):
            continue
        for method in HTTP_METHODS:
            operation = item.get(method)
            if not isinstance(operation, Mapping):
                continue
            ops.append(
                ApiOperation(
                    host=spec.asset_fqdn,
                    protocol=ApiProtocol.REST,
                    method=method,
                    path=join_path(spec.base_path, str(raw_path)),
                    operation_id=_str_or_none(operation.get("operationId")),
                )
            )
    return ops


def graphql_operations(spec: RawApiSpec) -> list[ApiOperation]:
    """Root fields of a GraphQL SDL, served over HTTP at the spec's base path."""
    try:
        schema = build_schema(spec.content.decode("utf-8"))
    except (GraphQLError, UnicodeDecodeError, TypeError) as exc:
        raise _malformed(spec, f"invalid GraphQL SDL: {exc}") from exc
    ops: list[ApiOperation] = []
    for root_name, root in (
        ("Query", schema.query_type),
        ("Mutation", schema.mutation_type),
        ("Subscription", schema.subscription_type),
    ):
        if root is None:
            continue
        for field_name in sorted(root.fields):
            ops.append(
                ApiOperation(
                    host=spec.asset_fqdn,
                    protocol=ApiProtocol.GRAPHQL,
                    method="POST",
                    path=spec.base_path,
                    operation_id=f"{root_name}.{field_name}",
                )
            )
    if schema.query_type is not None:
        # GraphQL-over-HTTP permits GET for queries.
        ops.append(
            ApiOperation(
                host=spec.asset_fqdn,
                protocol=ApiProtocol.GRAPHQL,
                method="GET",
                path=spec.base_path,
                operation_id="Query.*",
            )
        )
    return ops


def wsdl_operations(spec: RawApiSpec, reader_output: Mapping[str, Any]) -> list[ApiOperation]:
    """Operations reported by ``wsdl-reader-cli`` (php-soap/wsdl-reader).

    Expected shape (``tools/wsdl-cli/wsdl-reader-cli.php``)::

        {"services": [{"name": "...", "address": "https://host/path",
                       "operations": [{"name": "GetBalance", "soap_action": "..."}]}]}
    """
    services = reader_output.get("services")
    if not isinstance(services, list) or not services:
        raise _malformed(spec, "wsdl-reader returned no services")
    ops: list[ApiOperation] = []
    for service in services:
        if not isinstance(service, Mapping):
            continue
        address = str(service.get("address") or "")
        path = _path_of(address) or spec.base_path
        for operation in service.get("operations") or []:
            if isinstance(operation, Mapping) and operation.get("name"):
                ops.append(
                    ApiOperation(
                        host=spec.asset_fqdn,
                        protocol=ApiProtocol.SOAP,
                        method="POST",
                        path=path,
                        operation_id=str(operation["name"]),
                    )
                )
        # The service publishes its own contract at GET <address>?wsdl.
        ops.append(
            ApiOperation(
                host=spec.asset_fqdn,
                protocol=ApiProtocol.SOAP,
                method="GET",
                path=path,
                operation_id="wsdl",
            )
        )
    return ops


def documented_openapi(host: str, operations: Iterable[ApiOperation]) -> dict[str, Any]:
    """Render documented operations of one host as an OpenAPI 3.0 document for openapi-diff."""
    paths: dict[str, dict[str, Any]] = {}
    for op in sorted(operations, key=lambda o: (o.path, o.method, o.operation_id or "")):
        if op.host != host:
            continue
        entry = paths.setdefault(op.path, {})
        method = op.method.lower()
        existing = entry.get(method)
        op_id = op.operation_id or f"{method}_{op.path}"
        if existing is None:
            entry[method] = {
                "operationId": op_id,
                "x-praman-protocol": op.protocol.value,
                "parameters": _path_params(op.path),
                "responses": {"200": {"description": "documented"}},
            }
        else:
            existing["operationId"] = f"{existing['operationId']}|{op_id}"
    return {
        "openapi": "3.0.3",
        "info": {"title": f"documented {host}", "version": "praman"},
        "servers": [{"url": f"https://{host}"}],
        "paths": paths,
    }


# --------------------------------------------------------------------------- observed ops


def aggregate_traffic(
    events: Iterable[TrafficEvent], documented: Sequence[ApiOperation]
) -> list[ObservedOperation]:
    """Group allowed, well-formed requests by (host, method, templated path).

    When a request matches a documented operation structurally, the documented
    path text and protocol are used so both sides line up in openapi-diff.
    """
    documented_index: dict[tuple[str, str, tuple[str, ...]], ApiOperation] = {}
    for op in documented:
        documented_index.setdefault((op.host, op.method, path_shape(op.path)), op)

    groups: dict[tuple[str, str, str], list[TrafficEvent]] = defaultdict(list)
    meta: dict[tuple[str, str, str], ApiOperation] = {}
    for event in events:
        if event.waf_action == "block" or is_malformed_path(event.path):
            continue
        templated = template_path(event.path)
        doc = documented_index.get((event.host, event.method, path_shape(templated)))
        path = doc.path if doc else templated
        key = (event.host, event.method, path)
        groups[key].append(event)
        if key not in meta:
            meta[key] = ApiOperation(
                host=event.host,
                protocol=doc.protocol if doc else ApiProtocol.REST,
                method=event.method,
                path=path,
                operation_id=doc.operation_id if doc else None,
            )

    observed: list[ObservedOperation] = []
    for key in sorted(groups):
        items = sorted(groups[key], key=lambda e: e.observed_at)
        observed.append(
            ObservedOperation(
                operation=meta[key],
                hits=len(items),
                success_hits=sum(1 for e in items if 200 <= e.status < 300),
                statuses=tuple(sorted({e.status for e in items})),
                auth_present_hits=sum(1 for e in items if e.auth_present),
                first_seen=items[0].observed_at,
                last_seen=items[-1].observed_at,
                sample_paths=tuple(sorted({e.path.split("?", 1)[0] for e in items})[:5]),
                request_ids=tuple(e.request_id for e in items if e.request_id)[:10],
            )
        )
    return observed


def build_har(events: Iterable[TrafficEvent], *, host: str) -> dict[str, Any]:
    """HAR 1.2 of the *successful* requests to ``host``, for mitmproxy2swagger."""
    entries: list[dict[str, Any]] = []
    for event in sorted(events, key=lambda e: e.observed_at):
        if event.host != host or event.waf_action == "block" or is_malformed_path(event.path):
            continue
        if not 200 <= event.status < 300:
            continue
        entries.append(
            {
                "startedDateTime": event.observed_at.isoformat(),
                "time": 0,
                "request": {
                    "method": event.method,
                    "url": f"https://{host}{event.path.split('?', 1)[0]}",
                    "httpVersion": "HTTP/1.1",
                    "headers": [],
                    "queryString": [],
                    "cookies": [],
                    "headersSize": -1,
                    "bodySize": -1,
                },
                "response": {
                    "status": event.status,
                    "statusText": "",
                    "httpVersion": "HTTP/1.1",
                    "headers": [{"name": "content-type", "value": "text/plain"}],
                    "cookies": [],
                    "content": {"size": 0, "mimeType": "text/plain", "text": ""},
                    "redirectURL": "",
                    "headersSize": -1,
                    "bodySize": -1,
                },
                "cache": {},
                "timings": {"send": 0, "wait": 0, "receive": 0},
            }
        )
    return {
        "log": {"version": "1.2", "creator": {"name": "praman", "version": "1"}, "entries": entries}
    }


def mitmproxy2swagger_seed(host: str, observed: Iterable[ObservedOperation]) -> str:
    """Initial output file: pre-seeded ``x-path-templates`` so the tool needs no manual edit."""
    templates = sorted(
        {o.operation.path for o in observed if o.operation.host == host and o.success_hits}
    )
    seed = {
        "openapi": "3.0.0",
        "info": {"title": f"observed {host}", "version": "praman"},
        "servers": [{"url": f"https://{host}", "description": "observed traffic"}],
        "paths": {},
        "x-path-templates": templates,
    }
    return yaml.safe_dump(seed, sort_keys=False)


# --------------------------------------------------------------------------- tool output parsers


@dataclass(frozen=True)
class EndpointRef:
    method: str
    path: str

    @property
    def shape(self) -> tuple[str, ...]:
        return path_shape(self.path)


def parse_openapi_diff(report: Mapping[str, Any]) -> list[EndpointRef]:
    """``newEndpoints`` from OpenAPITools openapi-diff ``--json`` output."""
    endpoints = report.get("newEndpoints")
    if endpoints is None:
        return []
    if not isinstance(endpoints, list):
        raise AdapterError(
            AdapterErrorCode.MALFORMED_PAYLOAD, "openapi-diff newEndpoints is not a list"
        )
    refs: list[EndpointRef] = []
    for item in endpoints:
        if isinstance(item, Mapping) and item.get("pathUrl") and item.get("method"):
            refs.append(EndpointRef(str(item["method"]).upper(), str(item["pathUrl"])))
    return refs


@dataclass(frozen=True)
class CodeRoute:
    method: str
    path: str
    file: str
    line: int
    prefix_unknown: bool
    """The route string starts with an interpolated prefix (``f"{base}/x"``)."""

    @property
    def shape(self) -> tuple[str, ...]:
        return path_shape(self.path)


_INTERPOLATION_PREFIX = re.compile(r"^(?:\{[^{}/]+\}|\$\{[^{}/]+\})+")


def parse_semgrep_routes(report: Mapping[str, Any]) -> list[CodeRoute]:
    """Routes from ``semgrep --json`` with praman's route rules (``$METHOD``/``$PATH``)."""
    routes: list[CodeRoute] = []
    for result in report.get("results") or []:
        if not isinstance(result, Mapping):
            continue
        metavars = (result.get("extra") or {}).get("metavars") or {}
        raw_path = _metavar(metavars, "$PATH")
        mapping = _metavar(metavars, "$MAPPING")  # Spring @GetMapping / @PostMapping ...
        method = (
            _metavar(metavars, "$METHOD")
            or (mapping[: -len("Mapping")] if mapping and mapping.endswith("Mapping") else None)
            or _method_from_rule(str(result.get("check_id", "")))
        )
        if not raw_path or not method:
            continue
        path = raw_path.strip()
        is_fstring = path[:1] in {"f", "F"} and path[1:2] in {'"', "'"}
        if is_fstring:
            path = path[1:]
        path = path.strip("\"'`")
        prefix_unknown = bool(_INTERPOLATION_PREFIX.match(path))
        path = _INTERPOLATION_PREFIX.sub("", path) or "/"
        if is_fstring:  # f"{{x}}" is the literal "{x}"
            path = path.replace("{{", "{").replace("}}", "}")
        if not path.startswith("/"):
            path = "/" + path
        routes.append(
            CodeRoute(
                method=method.strip("\"'").upper(),
                path=path,
                file=str(result.get("path", "")),
                line=int((result.get("start") or {}).get("line", 0)),
                prefix_unknown=prefix_unknown,
            )
        )
    return routes


def find_code_route(op: ApiOperation, routes: Sequence[CodeRoute]) -> CodeRoute | None:
    shape = path_shape(op.path)
    for route in routes:
        if route.method != op.method:
            continue
        rshape = route.shape
        if rshape == shape:
            return route
        if route.prefix_unknown and rshape and len(rshape) <= len(shape):
            tail = shape[len(shape) - len(rshape) :]
            literal = [s for s in rshape if s != "{}"]
            if literal and all(a == b or "{}" in (a, b) for a, b in zip(tail, rshape, strict=True)):
                return route
    return None


# --------------------------------------------------------------------------- classification


def classify_shadow_apis(
    observed: Sequence[ObservedOperation],
    documented: Sequence[ApiOperation],
    new_endpoints_by_host: Mapping[str, Sequence[EndpointRef]],
    code_routes: Sequence[CodeRoute] = (),
    *,
    diff_reference: Mapping[str, str] | None = None,
) -> list[ShadowApiFinding]:
    """Apply the shadow-API rule. Both openapi-diff and the structural check must agree."""
    documented_shapes = {(op.host, op.method, path_shape(op.path)) for op in documented}
    findings: list[ShadowApiFinding] = []
    for obs in observed:
        op = obs.operation
        if obs.success_hits == 0:
            continue
        if (op.host, op.method, path_shape(op.path)) in documented_shapes:
            continue
        new_refs = new_endpoints_by_host.get(op.host, ())
        if not any(r.method == op.method and r.shape == path_shape(op.path) for r in new_refs):
            continue
        route = find_code_route(op, code_routes)
        evidence = [
            Evidence(
                source="traffic",
                kind="observed_request",
                value=(
                    f"{op.method} {sample} -> statuses {list(obs.statuses)}; "
                    f"{obs.success_hits}/{obs.hits} successful"
                ),
                observed_at=obs.last_seen,
                reference=", ".join(obs.request_ids[:3]) or None,
            )
            for sample in obs.sample_paths[:2]
        ]
        evidence.append(
            Evidence(
                source="openapi-diff",
                kind="new_endpoint",
                value=f"{op.method} {op.path} present at runtime, absent from documented specs",
                reference=(diff_reference or {}).get(op.host),
            )
        )
        if route is not None:
            evidence.append(
                Evidence(
                    source="semgrep",
                    kind="code_route",
                    value=f"{route.method} {route.path}",
                    reference=f"{route.file}:{route.line}",
                )
            )
        findings.append(
            ShadowApiFinding(
                asset_fqdn=op.host,
                protocol=op.protocol,
                method=op.method,
                path=op.path,
                hits=obs.hits,
                success_hits=obs.success_hits,
                statuses=obs.statuses,
                auth_present_ratio=round(obs.auth_present_hits / obs.hits, 2),
                first_seen=obs.first_seen,
                last_seen=obs.last_seen,
                found_in_code=route is not None,
                confidence=(
                    SHADOW_API_CODE_CONFIDENCE if route is not None else SHADOW_API_BASE_CONFIDENCE
                ),
                evidence=tuple(evidence),
            )
        )
    return findings


def build_inventory(
    specs: Sequence[RawApiSpec],
    documented: Sequence[ApiOperation],
    observed: Sequence[ObservedOperation],
    shadows: Sequence[ShadowApiFinding],
    *,
    internet_facing_hosts: frozenset[str] = frozenset(),
    edge_observed: bool = True,
) -> list[ApiInventoryItem]:
    """One inventory row per documented API plus one per shadow endpoint."""
    observed_hosts = {o.operation.host for o in observed}

    def exposure(host: str) -> str:
        if (edge_observed and host in observed_hosts) or host in internet_facing_hosts:
            return "internet"
        return "internal" if observed_hosts or internet_facing_hosts else "unknown"

    items: list[ApiInventoryItem] = []
    for spec in sorted(specs, key=lambda s: (s.asset_fqdn, s.base_path)):
        ops = tuple(
            op
            for op in documented
            if op.host == spec.asset_fqdn and op.path.startswith(spec.base_path)
        )
        items.append(
            ApiInventoryItem(
                name=spec.name,
                asset_fqdn=spec.asset_fqdn,
                protocol=spec.protocol,
                base_path=spec.base_path,
                version=spec.version,
                auth_type=spec.auth_type,
                exposure=exposure(spec.asset_fqdn),
                is_documented=True,
                is_shadow=False,
                operations=ops,
                confidence=1.0,
                evidence=(
                    Evidence(
                        source=f"spec:{spec.spec_format.value}",
                        kind="api_specification",
                        value=f"{spec.name} {spec.version or ''} sha256={spec.sha256[:16]}".strip(),
                        reference=spec.source_ref,
                    ),
                ),
            )
        )
    for shadow in shadows:
        items.append(
            ApiInventoryItem(
                name=f"Undocumented {shadow.method} {shadow.path}",
                asset_fqdn=shadow.asset_fqdn,
                protocol=shadow.protocol,
                base_path=shadow.path,
                version=None,
                auth_type="credential presented" if shadow.auth_present_ratio > 0 else "none seen",
                exposure=exposure(shadow.asset_fqdn),
                is_documented=False,
                is_shadow=True,
                operations=(
                    ApiOperation(
                        host=shadow.asset_fqdn,
                        protocol=shadow.protocol,
                        method=shadow.method,
                        path=shadow.path,
                    ),
                ),
                confidence=shadow.confidence,
                evidence=shadow.evidence,
            )
        )
    return items


# --------------------------------------------------------------------------- helpers


def _malformed(spec: RawApiSpec, message: str) -> AdapterError:
    return AdapterError(
        AdapterErrorCode.MALFORMED_PAYLOAD, f"{spec.name}: {message}", adapter="api_inventory"
    )


def _str_or_none(value: Any) -> str | None:
    return None if value is None else str(value)


def _path_of(url: str) -> str | None:
    if "://" not in url:
        return None
    rest = url.split("://", 1)[1]
    slash = rest.find("/")
    return "/" if slash < 0 else rest[slash:].split("?", 1)[0]


def _path_params(path: str) -> list[dict[str, Any]]:
    return [
        {"name": seg.strip("{}") or "param", "in": "path", "required": True,
         "schema": {"type": "string"}}
        for seg in path.split("/")
        if is_param_segment(seg) and seg.startswith("{")
    ]  # fmt: skip


def _metavar(metavars: Mapping[str, Any], name: str) -> str | None:
    value = metavars.get(name)
    if isinstance(value, Mapping):
        content = value.get("abstract_content")
        return None if content is None else str(content)
    return None


_RULE_METHOD = re.compile(r"(get|post|put|delete|patch)", re.IGNORECASE)


def _method_from_rule(check_id: str) -> str | None:
    tail = check_id.rsplit(".", 1)[-1]
    match = _RULE_METHOD.search(tail)
    return match.group(1) if match else None


def latest(values: Iterable[datetime]) -> datetime | None:
    return max(values, default=None)


def dumps(document: Mapping[str, Any]) -> str:
    return json.dumps(document, indent=2, sort_keys=True)

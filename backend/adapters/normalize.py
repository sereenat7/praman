"""Source-format parsers shared by Mode A and Mode B adapters.

Each parser turns one upstream format (CMDB row, WAF log line, CycloneDX
document, cloudlist line, OIDC discovery document, spec directory) into the
contract DTOs. Mode A and Mode B adapters that read the same format call the
same function, which is what makes their outputs identical.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import urlsplit

import yaml
from defusedxml import ElementTree as SafeET
from pydantic import ValidationError

from adapters.base import (
    AdapterError,
    AdapterErrorCode,
    ApiProtocol,
    AssetRecord,
    CloudResource,
    Environment,
    IdentityProviderConfig,
    Provenance,
    RawApiSpec,
    SbomComponent,
    SbomDocument,
    SpecFormat,
    TrafficEvent,
)

SPECS_INDEX_FILE = "specs_index.yaml"

_ENVIRONMENT_ALIASES: dict[str, Environment] = {
    "prod": Environment.PROD,
    "production": Environment.PROD,
    "prd": Environment.PROD,
    "live": Environment.PROD,
    "uat": Environment.UAT,
    "user acceptance": Environment.UAT,
    "staging": Environment.UAT,
    "stage": Environment.UAT,
    "preprod": Environment.UAT,
    "pre-prod": Environment.UAT,
    "qa": Environment.QA,
    "quality assurance": Environment.QA,
    "dev": Environment.DEV,
    "development": Environment.DEV,
    "test": Environment.TEST,
    "testing": Environment.TEST,
    "sit": Environment.TEST,
    "sandbox": Environment.SANDBOX,
    "sbx": Environment.SANDBOX,
}

_TRUE = {"true", "yes", "y", "1", "t"}
_FALSE = {"false", "no", "n", "0", "f", ""}


def normalise_environment(value: object) -> Environment | None:
    """Map free-text CMDB environment labels onto the PRD classes; unknown -> ``None``."""
    if value is None:
        return None
    return _ENVIRONMENT_ALIASES.get(str(value).strip().lower())


def parse_bool(value: object, *, field: str) -> bool:
    if isinstance(value, bool):
        return value
    text = str(value if value is not None else "").strip().lower()
    if text in _TRUE:
        return True
    if text in _FALSE:
        return False
    raise ValueError(f"{field}: cannot interpret {value!r} as a boolean")


def text_value(value: object) -> str | None:
    """Plain text from scalars or display objects (ServiceNow ``display_value``, NetBox refs)."""
    if value is None:
        return None
    if isinstance(value, Mapping):
        for key in ("display_value", "label", "name", "value"):
            if value.get(key) not in (None, ""):
                return str(value[key]).strip() or None
        return None
    text = str(value).strip()
    return text or None


def lookup(row: Mapping[str, Any], dotted: str) -> object:
    """Read ``a.b.c`` from nested mappings; missing keys give ``None``."""
    current: object = row
    for part in dotted.split("."):
        if not isinstance(current, Mapping):
            return None
        current = current.get(part)
    return current


# --------------------------------------------------------------------------- assets

ASSET_FIELDS = (
    "external_id",
    "fqdn",
    "ip_address",
    "application",
    "business_unit",
    "owner_group",
    "environment",
    "criticality",
    "internet_facing",
    "lifecycle_status",
)


def asset_from_row(
    row: Mapping[str, Any], field_map: Mapping[str, str], provenance: Provenance, *, adapter: str
) -> AssetRecord | None:
    """Build an :class:`AssetRecord`; rows without a hostname are skipped (``None``)."""
    values = {name: lookup(row, field_map[name]) for name in ASSET_FIELDS}
    fqdn = text_value(values["fqdn"])
    if not fqdn:
        return None
    try:
        return AssetRecord(
            provenance=provenance,
            external_id=text_value(values["external_id"]) or fqdn,
            fqdn=fqdn,
            ip_address=text_value(values["ip_address"]),
            application=text_value(values["application"]),
            business_unit=text_value(values["business_unit"]),
            owner_group=text_value(values["owner_group"]),
            environment=normalise_environment(text_value(values["environment"])),
            criticality=text_value(values["criticality"]),
            internet_facing=parse_bool(
                text_value(values["internet_facing"]) or "false", field="internet_facing"
            ),
            lifecycle_status=text_value(values["lifecycle_status"]),
        )
    except (ValidationError, ValueError) as exc:
        raise AdapterError(
            AdapterErrorCode.MALFORMED_PAYLOAD,
            f"invalid asset row for {fqdn!r}: {exc}",
            adapter=adapter,
        ) from exc


# --------------------------------------------------------------------------- API specs

_FORMAT_BY_SUFFIX = {
    ".json": SpecFormat.OPENAPI_JSON,
    ".yaml": SpecFormat.OPENAPI_YAML,
    ".yml": SpecFormat.OPENAPI_YAML,
    ".wsdl": SpecFormat.WSDL,
    ".xml": SpecFormat.WSDL,
    ".graphql": SpecFormat.GRAPHQL_SDL,
    ".graphqls": SpecFormat.GRAPHQL_SDL,
    ".gql": SpecFormat.GRAPHQL_SDL,
}
_PROTOCOL_BY_FORMAT = {
    SpecFormat.OPENAPI_JSON: ApiProtocol.REST,
    SpecFormat.OPENAPI_YAML: ApiProtocol.REST,
    SpecFormat.WSDL: ApiProtocol.SOAP,
    SpecFormat.GRAPHQL_SDL: ApiProtocol.GRAPHQL,
}
_WSDL_NS = "http://schemas.xmlsoap.org/wsdl/"
_SOAP_NS = ("http://schemas.xmlsoap.org/wsdl/soap/", "http://schemas.xmlsoap.org/wsdl/soap12/")
_WS_SECURITY_NS = (
    "http://docs.oasis-open.org/ws-sx/ws-securitypolicy/200702",
    "http://schemas.xmlsoap.org/ws/2005/07/securitypolicy",
)
_VERSION_SUFFIX = re.compile(r"(\d+(?:\.\d+)+)/?$")


def spec_format_for(filename: str) -> SpecFormat | None:
    return _FORMAT_BY_SUFFIX.get(PurePosixPath(filename).suffix.lower())


def _load_openapi(content: bytes, fmt: SpecFormat) -> Mapping[str, Any]:
    document = json.loads(content) if fmt is SpecFormat.OPENAPI_JSON else yaml.safe_load(content)
    if not isinstance(document, Mapping) or not ("openapi" in document or "swagger" in document):
        raise ValueError("not an OpenAPI/Swagger document")
    return document


def _openapi_auth_type(document: Mapping[str, Any]) -> str | None:
    schemes = lookup(document, "components.securitySchemes") or lookup(
        document, "securityDefinitions"
    )
    if not isinstance(schemes, Mapping) or not schemes:
        return None
    kinds = {str(s.get("type", "")).lower(): s for s in schemes.values() if isinstance(s, Mapping)}
    if "oauth2" in kinds or "openidconnect" in kinds:
        return "OAuth2"
    if "http" in kinds:
        return "Bearer" if str(kinds["http"].get("scheme", "")).lower() == "bearer" else "Basic"
    if "apikey" in kinds:
        return "API Key"
    if "mutualtls" in kinds:
        return "mTLS"
    return None


def derive_spec_metadata(filename: str, content: bytes) -> dict[str, Any]:
    """Read name/host/base path/version/auth from an OpenAPI or WSDL document.

    GraphQL SDL carries no endpoint information and needs an index entry.
    """
    fmt = spec_format_for(filename)
    if fmt is None or fmt is SpecFormat.GRAPHQL_SDL:
        raise ValueError(f"cannot derive endpoint metadata from {filename!r}")
    if fmt is SpecFormat.WSDL:
        root = SafeET.fromstring(content)
        address = None
        for ns in _SOAP_NS:
            address = root.find(f".//{{{_WSDL_NS}}}service//{{{ns}}}address")
            if address is not None:
                break
        service = root.find(f"{{{_WSDL_NS}}}service")
        if address is None or service is None:
            raise ValueError("WSDL has no service/soap:address")
        location = urlsplit(address.get("location", ""))
        version_match = _VERSION_SUFFIX.search(root.get("targetNamespace", ""))
        secured = any(root.find(f".//{{{ns}}}UsernameToken") is not None for ns in _WS_SECURITY_NS)
        return {
            "name": service.get("name", PurePosixPath(filename).stem),
            "asset_fqdn": location.hostname or "",
            "protocol": ApiProtocol.SOAP,
            "spec_format": fmt,
            "base_path": location.path or "/",
            "version": version_match.group(1) if version_match else None,
            "auth_type": "WS-Security" if secured else None,
        }
    document = _load_openapi(content, fmt)
    servers = document.get("servers") or []
    if servers and isinstance(servers[0], Mapping):
        server = urlsplit(str(servers[0].get("url", "")))
        host, base_path = server.hostname or "", server.path or "/"
    else:  # Swagger 2.0
        host = str(document.get("host", "")).split(":")[0]
        base_path = str(document.get("basePath", "/"))
    info = document.get("info") or {}
    return {
        "name": str(info.get("title") or PurePosixPath(filename).stem),
        "asset_fqdn": host,
        "protocol": ApiProtocol.REST,
        "spec_format": fmt,
        "base_path": base_path,
        "version": str(info["version"]) if info.get("version") is not None else None,
        "auth_type": _openapi_auth_type(document),
    }


def load_specs_index(content: bytes) -> list[dict[str, Any]]:
    data = yaml.safe_load(content)
    if not isinstance(data, Mapping) or not isinstance(data.get("specs"), list):
        raise ValueError(f"{SPECS_INDEX_FILE} must contain a 'specs' list")
    entries: list[dict[str, Any]] = []
    for entry in data["specs"]:
        if not isinstance(entry, Mapping) or "file" not in entry:
            raise ValueError(f"{SPECS_INDEX_FILE} entries need a 'file' key")
        entries.append(dict(entry))
    return entries


def spec_from_content(
    *,
    filename: str,
    content: bytes,
    provenance: Provenance,
    adapter: str,
    source_ref: str,
    index_entry: Mapping[str, Any] | None = None,
) -> RawApiSpec:
    """Build a :class:`RawApiSpec`. An index entry wins over document-derived metadata."""
    fmt = spec_format_for(filename)
    if fmt is None:
        raise AdapterError(
            AdapterErrorCode.MALFORMED_PAYLOAD,
            f"unsupported spec file {filename!r}",
            adapter=adapter,
        )
    try:
        if index_entry is not None:
            version = index_entry.get("version")
            meta: dict[str, Any] = {
                "name": index_entry["name"],
                "asset_fqdn": index_entry["asset_fqdn"],
                "protocol": ApiProtocol(index_entry.get("protocol") or _PROTOCOL_BY_FORMAT[fmt]),
                "spec_format": fmt,
                "base_path": index_entry["base_path"],
                "version": None if version is None else str(version),
                "auth_type": index_entry.get("auth_type"),
            }
        else:
            meta = derive_spec_metadata(filename, content)
        return RawApiSpec(provenance=provenance, content=content, source_ref=source_ref, **meta)
    except (KeyError, ValueError, ValidationError, SafeET.ParseError) as exc:
        raise AdapterError(
            AdapterErrorCode.MALFORMED_PAYLOAD,
            f"cannot describe spec {filename!r}: {exc}",
            adapter=adapter,
        ) from exc


def specs_from_directory(
    directory: Path, provenance: Provenance, *, adapter: str
) -> list[RawApiSpec]:
    """Load every spec listed in ``<directory>/specs_index.yaml`` (sim_dir and git sources)."""
    index_path = directory / SPECS_INDEX_FILE
    if not index_path.is_file():
        raise AdapterError(
            AdapterErrorCode.NOT_FOUND,
            f"{SPECS_INDEX_FILE} not found in {directory}",
            adapter=adapter,
        )
    try:
        entries = load_specs_index(index_path.read_bytes())
    except (ValueError, yaml.YAMLError) as exc:
        raise AdapterError(AdapterErrorCode.MALFORMED_PAYLOAD, str(exc), adapter=adapter) from exc
    root = directory.resolve()
    specs: list[RawApiSpec] = []
    for entry in entries:
        path = (root / str(entry["file"])).resolve()
        if root not in path.parents:
            raise AdapterError(
                AdapterErrorCode.PATH_OUTSIDE_SIM_ROOT,
                f"index entry {entry['file']!r} escapes the spec directory",
                adapter=adapter,
            )
        if not path.is_file():
            raise AdapterError(
                AdapterErrorCode.NOT_FOUND,
                f"spec file {entry['file']!r} missing",
                adapter=adapter,
            )
        specs.append(
            spec_from_content(
                filename=path.name,
                content=path.read_bytes(),
                provenance=provenance,
                adapter=adapter,
                source_ref=str(entry["file"]),
                index_entry=entry,
            )
        )
    return specs


def specs_from_files(
    files: Mapping[str, bytes], provenance: Provenance, *, adapter: str
) -> tuple[list[RawApiSpec], list[str]]:
    """Describe in-memory spec files fetched from an API gateway or API hub.

    If the set contains ``specs_index.yaml`` it is authoritative (same as a
    directory source). Otherwise metadata is derived from each document;
    GraphQL SDL files cannot be placed on an asset without an index and are
    returned in the second element as skipped.
    """
    by_name = {PurePosixPath(name).as_posix(): content for name, content in files.items()}
    index_key = next((k for k in by_name if PurePosixPath(k).name == SPECS_INDEX_FILE), None)
    specs: list[RawApiSpec] = []
    skipped: list[str] = []
    if index_key is not None:
        prefix = str(PurePosixPath(index_key).parent)
        try:
            entries = load_specs_index(by_name[index_key])
        except (ValueError, yaml.YAMLError) as exc:
            raise AdapterError(
                AdapterErrorCode.MALFORMED_PAYLOAD, str(exc), adapter=adapter
            ) from exc
        for entry in entries:
            key = str(entry["file"]) if prefix == "." else f"{prefix}/{entry['file']}"
            if key not in by_name:
                raise AdapterError(
                    AdapterErrorCode.NOT_FOUND, f"spec file {key!r} missing", adapter=adapter
                )
            specs.append(
                spec_from_content(
                    filename=key,
                    content=by_name[key],
                    provenance=provenance,
                    adapter=adapter,
                    source_ref=key,
                    index_entry=entry,
                )
            )
        return specs, skipped
    for key in sorted(by_name):
        fmt = spec_format_for(key)
        if fmt is None or fmt is SpecFormat.GRAPHQL_SDL:
            skipped.append(key)
            continue
        specs.append(
            spec_from_content(
                filename=key,
                content=by_name[key],
                provenance=provenance,
                adapter=adapter,
                source_ref=key,
            )
        )
    return specs, skipped


# --------------------------------------------------------------------------- traffic

WAF_FIELDS = (
    "observed_at",
    "host",
    "method",
    "uri",
    "status",
    "client_ip",
    "user_agent",
    "waf_action",
    "authorization",
    "bytes_sent",
    "request_id",
)
WAF_DEFAULT_MAP: dict[str, str] = {
    "observed_at": "ts",
    "host": "host",
    "method": "method",
    "uri": "uri",
    "status": "status",
    "client_ip": "client_ip",
    "user_agent": "ua",
    "waf_action": "waf_action",
    "authorization": "authorization",
    "bytes_sent": "bytes",
    "request_id": "request_id",
}


def parse_timestamp(value: object) -> datetime:
    """ISO-8601 (``Z`` allowed), epoch seconds, or epoch nanoseconds -> aware UTC datetime."""
    if isinstance(value, int | float) and not isinstance(value, bool):
        seconds = value / 1e9 if value > 1e14 else float(value)
        return datetime.fromtimestamp(seconds, tz=UTC)
    text = str(value).strip()
    if text.isdigit():
        return parse_timestamp(int(text))
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        raise ValueError(f"timestamp {value!r} has no timezone")
    return parsed.astimezone(UTC)


def split_uri(uri: str) -> tuple[str, bool]:
    path, sep, _ = uri.partition("?")
    return (path or "/"), bool(sep)


def traffic_from_waf(
    record: Mapping[str, Any], field_map: Mapping[str, str], provenance: Provenance, *, adapter: str
) -> TrafficEvent:
    values = {name: lookup(record, field_map[name]) for name in WAF_FIELDS}
    try:
        path, query_present = split_uri(str(values["uri"] or "/"))
        action = text_value(values["waf_action"])
        auth = text_value(values["authorization"])
        bytes_sent = values["bytes_sent"]
        return TrafficEvent(
            provenance=provenance,
            observed_at=parse_timestamp(values["observed_at"]),
            host=str(values["host"]),
            method=str(values["method"]),
            path=path,
            query_present=query_present,
            status=int(str(values["status"])),
            client_ip=text_value(values["client_ip"]),
            user_agent=text_value(values["user_agent"]),
            waf_action=action.lower() if action else None,
            auth_present=None if auth is None else auth.lower() in {"present", "true", "yes"},
            bytes_sent=None if bytes_sent in (None, "") else int(str(bytes_sent)),
            request_id=text_value(values["request_id"]),
        )
    except (ValueError, TypeError, ValidationError) as exc:
        raise AdapterError(
            AdapterErrorCode.MALFORMED_PAYLOAD, f"invalid WAF record: {exc}", adapter=adapter
        ) from exc


def json_lines(content: bytes | str, *, adapter: str) -> list[dict[str, Any]]:
    text = content.decode("utf-8") if isinstance(content, bytes) else content
    rows: list[dict[str, Any]] = []
    for number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as exc:
            raise AdapterError(
                AdapterErrorCode.MALFORMED_PAYLOAD, f"line {number}: {exc.msg}", adapter=adapter
            ) from exc
        if not isinstance(row, dict):
            raise AdapterError(
                AdapterErrorCode.MALFORMED_PAYLOAD,
                f"line {number}: not an object",
                adapter=adapter,
            )
        rows.append(row)
    return rows


# --------------------------------------------------------------------------- SBOMs


def sbom_from_cyclonedx(
    content: bytes,
    provenance: Provenance,
    *,
    adapter: str,
    project_name: str | None = None,
    project_version: str | None = None,
) -> SbomDocument:
    """Parse a CycloneDX JSON BOM. Project identity defaults to ``metadata.component``."""
    try:
        document = json.loads(content)
        if not isinstance(document, Mapping) or document.get("bomFormat") != "CycloneDX":
            raise ValueError("not a CycloneDX JSON document")
        root = lookup(document, "metadata.component")
        meta = root if isinstance(root, Mapping) else {}
        name = project_name or text_value(meta.get("name"))
        if not name:
            raise ValueError("BOM has no metadata.component.name and no project name was given")
        components = tuple(
            SbomComponent(
                type=str(c.get("type", "library")),
                name=str(c["name"]),
                version=text_value(c.get("version")),
                group=text_value(c.get("group")),
                purl=text_value(c.get("purl")),
            )
            for c in document.get("components") or []
            if isinstance(c, Mapping)
        )
        return SbomDocument(
            provenance=provenance,
            project_name=name,
            project_version=project_version or text_value(meta.get("version")),
            spec_version=str(document.get("specVersion", "")),
            serial_number=text_value(document.get("serialNumber")),
            components=components,
            content=content,
        )
    except (ValueError, KeyError, TypeError, ValidationError) as exc:
        raise AdapterError(
            AdapterErrorCode.MALFORMED_PAYLOAD, f"invalid CycloneDX BOM: {exc}", adapter=adapter
        ) from exc


# --------------------------------------------------------------------------- cloud


def cloud_from_cloudlist(
    row: Mapping[str, Any], provenance: Provenance, *, adapter: str
) -> CloudResource:
    try:
        dns = text_value(row.get("dns_name"))
        return CloudResource(
            provenance=provenance,
            provider=str(row["provider"]),
            account_id=str(row.get("id") or ""),
            service=text_value(row.get("service")),
            public=parse_bool(row.get("public", False), field="public"),
            public_ipv4=text_value(row.get("public_ipv4")),
            private_ipv4=text_value(row.get("private_ipv4")),
            dns_name=dns.lower().rstrip(".") if dns else None,
        )
    except (KeyError, ValueError, ValidationError) as exc:
        raise AdapterError(
            AdapterErrorCode.MALFORMED_PAYLOAD, f"invalid cloudlist record: {exc}", adapter=adapter
        ) from exc


# --------------------------------------------------------------------------- OIDC


def idp_from_discovery(
    document: Mapping[str, Any], provenance: Provenance, *, adapter: str
) -> IdentityProviderConfig:
    try:
        return IdentityProviderConfig(
            provenance=provenance,
            issuer=str(document["issuer"]),
            authorization_endpoint=str(document["authorization_endpoint"]),
            token_endpoint=str(document["token_endpoint"]),
            jwks_uri=str(document["jwks_uri"]),
            userinfo_endpoint=text_value(document.get("userinfo_endpoint")),
            id_token_signing_alg_values=tuple(
                document.get("id_token_signing_alg_values_supported") or ()
            ),
            scopes_supported=tuple(document.get("scopes_supported") or ()),
        )
    except (KeyError, ValidationError) as exc:
        raise AdapterError(
            AdapterErrorCode.MALFORMED_PAYLOAD,
            f"invalid OIDC discovery document: {exc}",
            adapter=adapter,
        ) from exc

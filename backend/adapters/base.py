"""Dual-Mode adapter contract.

Six internal feeds (``docs/architecture.md`` section 2) are each served by one
adapter chosen from the scheme of its ``*_SOURCE`` environment variable:

* asset inventory ``ASSET_INVENTORY_SOURCE``: ``sim_csv`` -> ``servicenow`` / ``netbox``
* API specifications ``API_SPEC_SOURCE``: ``sim_dir`` -> ``kong`` / ``apigee`` / ``git``
* traffic telemetry ``TRAFFIC_TELEMETRY_SOURCE``: ``sim_waf`` -> ``waf_stream`` /
  ``pixie`` / ``hubble``
* SBOMs ``SBOM_SOURCE``: ``sim_sbom`` -> ``cicd_webhook`` (CI -> Dependency-Track)
* cloud inventory ``CLOUD_INVENTORY_SOURCE``: ``sim_cloud`` -> ``cloudlist``
* identity provider ``AUTH_SSO_INTEGRATION``: ``oidc_mock`` -> ``oidc_enterprise``

Every adapter yields the same frozen DTOs. Downstream code (Temporal
activities, classifiers, graph writers) depends only on this module, so a feed
can move from Mode A to Mode B, alone or together with others, by changing its
environment variable.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
from abc import ABC, abstractmethod
from collections.abc import AsyncIterator, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any, ClassVar, Literal, Protocol
from urllib.parse import parse_qsl, urlsplit

import httpx
import structlog
from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    SecretStr,
    computed_field,
    field_validator,
)

log = structlog.get_logger("praman.adapters")


# --------------------------------------------------------------------------- enums & errors


class Feed(StrEnum):
    ASSET_INVENTORY = "asset_inventory"
    API_SPECS = "api_specs"
    TRAFFIC_TELEMETRY = "traffic_telemetry"
    SBOM = "sbom"
    CLOUD_INVENTORY = "cloud_inventory"
    IDENTITY_PROVIDER = "identity_provider"


class SourceKind(StrEnum):
    """``sim`` = Mode A simulation feed, ``live`` = Mode B bank system."""

    SIM = "sim"
    LIVE = "live"


class Environment(StrEnum):
    """Declared deployment environment (PRD T2.1 classes, minus the classifier-only
    ``Unclassified (Low Confidence)`` outcome)."""

    PROD = "Prod"
    UAT = "UAT"
    QA = "QA"
    DEV = "Dev"
    TEST = "Test"
    SANDBOX = "Sandbox"


class ApiProtocol(StrEnum):
    REST = "REST"
    SOAP = "SOAP"
    GRAPHQL = "GraphQL"


class SpecFormat(StrEnum):
    OPENAPI_JSON = "openapi_json"
    OPENAPI_YAML = "openapi_yaml"
    WSDL = "wsdl"
    GRAPHQL_SDL = "graphql_sdl"


class AdapterErrorCode(StrEnum):
    UNSUPPORTED_SOURCE = "UNSUPPORTED_SOURCE"
    WRONG_FEED = "WRONG_FEED"
    INVALID_SOURCE_URI = "INVALID_SOURCE_URI"
    CREDENTIALS_IN_URI = "CREDENTIALS_IN_URI"
    INSECURE_TRANSPORT = "INSECURE_TRANSPORT"
    MISSING_CREDENTIALS = "MISSING_CREDENTIALS"
    PATH_OUTSIDE_SIM_ROOT = "PATH_OUTSIDE_SIM_ROOT"
    NOT_FOUND = "NOT_FOUND"
    UNAUTHORIZED = "UNAUTHORIZED"
    UPSTREAM_ERROR = "UPSTREAM_ERROR"
    UNAVAILABLE = "UNAVAILABLE"
    MALFORMED_PAYLOAD = "MALFORMED_PAYLOAD"
    COMMAND_FAILED = "COMMAND_FAILED"


class AdapterError(Exception):
    """An adapter could not produce records. Temporal activities retry retryable codes."""

    def __init__(
        self,
        code: AdapterErrorCode,
        message: str,
        *,
        adapter: str = "",
        details: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(f"[{code}] {adapter + ': ' if adapter else ''}{message}")
        self.code = code
        self.message = message
        self.adapter = adapter
        self.details = dict(details or {})

    @property
    def retryable(self) -> bool:
        return self.code in {AdapterErrorCode.UNAVAILABLE, AdapterErrorCode.UPSTREAM_ERROR}


# --------------------------------------------------------------------------- source URIs

_SECRET_QUERY_HINTS = ("token", "secret", "password", "passwd", "apikey", "api_key")


@dataclass(frozen=True)
class SourceUri:
    """``scheme://target`` from a ``*_SOURCE`` variable.

    ``target`` is a path (``sim_csv://sim/data/cmdb_assets.csv``), a host plus
    path (``servicenow://bank.service-now.com?table=cmdb_ci_server``) or a nested
    absolute URL (``oidc_enterprise://https://sso.bank.internal/realms/bank``).
    Credentials are never accepted inside the URI; they come from ``SecretStr``
    settings, so the raw URI is safe to log.
    """

    raw: str
    scheme: str
    target: str
    query: Mapping[str, str] = field(default_factory=dict)

    @classmethod
    def parse(cls, raw: str) -> SourceUri:
        value = raw.strip()
        scheme, sep, rest = value.partition("://")
        if not sep or not scheme or not rest:
            raise AdapterError(
                AdapterErrorCode.INVALID_SOURCE_URI, f"expected scheme://target, got {raw!r}"
            )
        scheme = scheme.lower()
        if not scheme.replace("_", "").isalnum():
            raise AdapterError(AdapterErrorCode.INVALID_SOURCE_URI, f"invalid scheme {scheme!r}")
        target, _, query_string = rest.partition("?")
        authority = urlsplit(target).netloc if "://" in target else target.split("/", 1)[0]
        if "@" in authority:
            raise AdapterError(
                AdapterErrorCode.CREDENTIALS_IN_URI,
                "credentials must come from environment secrets, not the source URI",
            )
        query = dict(parse_qsl(query_string, keep_blank_values=True))
        for key in query:
            lowered = key.lower()
            if not key.startswith("map.") and any(h in lowered for h in _SECRET_QUERY_HINTS):
                raise AdapterError(
                    AdapterErrorCode.CREDENTIALS_IN_URI,
                    f"query parameter {key!r} looks like a credential; use an env secret",
                )
        return cls(raw=value, scheme=scheme, target=target, query=query)

    @property
    def redacted(self) -> str:
        """Safe for logs and provenance (the parser already rejects embedded credentials)."""
        return self.raw

    def url(self, *, default_scheme: str = "https", path: str = "") -> str:
        """Absolute URL for HTTP adapters (``target`` plus an optional sub-path)."""
        base = self.target if "://" in self.target else f"{default_scheme}://{self.target}"
        return base.rstrip("/") + path

    def https_url(self, *, adapter: str, path: str = "") -> str:
        """Like :meth:`url` but refuses anything other than HTTPS (Mode B)."""
        value = self.url(path=path)
        if urlsplit(value).scheme != "https":
            raise AdapterError(
                AdapterErrorCode.INSECURE_TRANSPORT,
                "live bank integrations must use HTTPS",
                adapter=adapter,
            )
        return value

    def field_map(self, defaults: Mapping[str, str]) -> dict[str, str]:
        """DTO-field -> upstream-field mapping, overridable with ``?map.<field>=<upstream>``."""
        mapping = dict(defaults)
        for key, value in self.query.items():
            if key.startswith("map."):
                name = key[4:]
                if name not in defaults:
                    raise AdapterError(
                        AdapterErrorCode.INVALID_SOURCE_URI, f"unknown field mapping {name!r}"
                    )
                mapping[name] = value
        return mapping


# --------------------------------------------------------------------------- DTOs


def normalise_hostname(value: str) -> str:
    host = value.strip().lower().rstrip(".")
    if not host or any(c.isspace() for c in host) or "/" in host:
        raise ValueError(f"invalid hostname {value!r}")
    return host


class Provenance(BaseModel):
    """Where a record came from. Excluded from Mode A/B contract comparisons."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    adapter: str
    source_kind: SourceKind
    source: str
    fetched_at: AwareDatetime
    confidence: float = Field(ge=0.0, le=1.0)


class AdapterRecord(BaseModel):
    """Base for every DTO. ``contract_view`` is what must match across modes."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    CONTRACT_EXCLUDE: ClassVar[frozenset[str]] = frozenset({"provenance"})

    provenance: Provenance

    def contract_view(self) -> dict[str, Any]:
        data: dict[str, Any] = self.model_dump(mode="json", exclude=set(self.CONTRACT_EXCLUDE))
        return data


class AssetRecord(AdapterRecord):
    """One configuration item from the CMDB / IPAM."""

    CONTRACT_EXCLUDE: ClassVar[frozenset[str]] = frozenset({"provenance", "external_id"})

    external_id: str
    fqdn: str
    ip_address: str | None = None
    application: str | None = None
    business_unit: str | None = None
    owner_group: str | None = None
    environment: Environment | None = None
    criticality: str | None = None
    internet_facing: bool = False
    lifecycle_status: str | None = None

    @field_validator("fqdn")
    @classmethod
    def _fqdn(cls, value: str) -> str:
        return normalise_hostname(value)

    @field_validator("ip_address")
    @classmethod
    def _valid_ip(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None
        return str(ipaddress.ip_address(value.strip().split("/")[0]))


class RawApiSpec(AdapterRecord):
    """A documented API specification, unparsed. Phase 3 parsers interpret ``content``."""

    CONTRACT_EXCLUDE: ClassVar[frozenset[str]] = frozenset({"provenance", "source_ref", "content"})

    name: str
    asset_fqdn: str
    protocol: ApiProtocol
    spec_format: SpecFormat
    base_path: str
    version: str | None = None
    auth_type: str | None = None
    content: bytes
    source_ref: str

    @field_validator("asset_fqdn")
    @classmethod
    def _fqdn(cls, value: str) -> str:
        return normalise_hostname(value)

    @field_validator("base_path")
    @classmethod
    def _path(cls, value: str) -> str:
        return "/" + value.strip().strip("/")

    @computed_field  # type: ignore[prop-decorator]
    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.content).hexdigest()


class TrafficEvent(AdapterRecord):
    """One observed HTTP request/response pair (WAF log, eBPF, Hubble flow)."""

    CONTRACT_FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"observed_at", "host", "method", "path", "status"}
    )

    observed_at: AwareDatetime
    host: str
    method: str
    path: str
    query_present: bool = False
    status: int = Field(ge=100, le=599)
    client_ip: str | None = None
    user_agent: str | None = None
    waf_action: Literal["allow", "block", "challenge"] | None = None
    auth_present: bool | None = None
    bytes_sent: int | None = Field(default=None, ge=0)
    request_id: str | None = None

    @field_validator("host")
    @classmethod
    def _host(cls, value: str) -> str:
        return normalise_hostname(value.split(":")[0])

    @field_validator("method")
    @classmethod
    def _upper(cls, value: str) -> str:
        return value.strip().upper()

    @field_validator("observed_at")
    @classmethod
    def _utc(cls, value: datetime) -> datetime:
        return value.astimezone(UTC)

    def contract_view(self) -> dict[str, Any]:
        # eBPF / Hubble sources carry fewer attributes than a WAF log; only the
        # request identity and outcome are part of the cross-mode contract.
        data: dict[str, Any] = self.model_dump(mode="json", include=set(self.CONTRACT_FIELDS))
        return data


class SbomComponent(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    type: str
    name: str
    version: str | None = None
    group: str | None = None
    purl: str | None = None


class SbomDocument(AdapterRecord):
    """A CycloneDX SBOM for one application (``project_name`` = CMDB ``application``)."""

    CONTRACT_EXCLUDE: ClassVar[frozenset[str]] = frozenset(
        {"provenance", "content", "serial_number", "spec_version", "sha256"}
    )

    project_name: str
    project_version: str | None = None
    spec_version: str
    serial_number: str | None = None
    components: tuple[SbomComponent, ...]
    content: bytes

    @field_validator("components")
    @classmethod
    def _sorted(cls, value: tuple[SbomComponent, ...]) -> tuple[SbomComponent, ...]:
        return tuple(sorted(value, key=lambda c: (c.purl or "", c.group or "", c.name)))

    @computed_field  # type: ignore[prop-decorator]
    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.content).hexdigest()


class CloudResource(AdapterRecord):
    """One host/IP/DNS asset from ProjectDiscovery cloudlist output."""

    provider: str
    account_id: str
    service: str | None = None
    public: bool
    public_ipv4: str | None = None
    private_ipv4: str | None = None
    dns_name: str | None = None


class IdentityProviderConfig(AdapterRecord):
    """OIDC discovery metadata used by the L5 RBAC layer to validate JWTs."""

    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    jwks_uri: str
    userinfo_endpoint: str | None = None
    id_token_signing_alg_values: tuple[str, ...] = ()
    scopes_supported: tuple[str, ...] = ()


class AdapterHealth(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    feed: Feed
    adapter: str
    source_kind: SourceKind
    source: str
    ok: bool
    detail: str
    checked_at: AwareDatetime


# --------------------------------------------------------------------------- runtime context


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: bytes
    stderr: bytes


class CommandRunner(Protocol):
    """Executes external CLIs (git, px, hubble, cloudlist) without a shell."""

    async def run(
        self, argv: Sequence[str], *, env: Mapping[str, str] | None, timeout_seconds: float
    ) -> CommandResult: ...


class SubprocessRunner:
    """Default :class:`CommandRunner` using ``asyncio.create_subprocess_exec``."""

    async def run(
        self, argv: Sequence[str], *, env: Mapping[str, str] | None, timeout_seconds: float
    ) -> CommandResult:
        try:
            proc = await asyncio.create_subprocess_exec(
                *argv,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=dict(env) if env is not None else None,
            )
        except FileNotFoundError as exc:
            raise AdapterError(
                AdapterErrorCode.COMMAND_FAILED, f"executable not found: {argv[0]}"
            ) from exc
        try:
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout_seconds)
        except TimeoutError as exc:
            proc.kill()
            await proc.wait()
            raise AdapterError(
                AdapterErrorCode.UNAVAILABLE, f"{argv[0]} timed out after {timeout_seconds:.0f}s"
            ) from exc
        return CommandResult(returncode=proc.returncode or 0, stdout=stdout, stderr=stderr)


@dataclass(frozen=True)
class AdapterCredentials:
    """Mode B secrets, injected from the environment (never from source URIs)."""

    servicenow_token: SecretStr | None = None
    netbox_token: SecretStr | None = None
    kong_admin_token: SecretStr | None = None
    apigee_access_token: SecretStr | None = None
    git_specs_token: SecretStr | None = None
    waf_stream_token: SecretStr | None = None
    dtrack_api_key: SecretStr | None = None
    pixie_api_key: SecretStr | None = None


def utcnow() -> datetime:
    return datetime.now(UTC)


@dataclass(frozen=True)
class AdapterContext:
    """Shared clients and settings handed to every adapter."""

    http: httpx.AsyncClient
    runner: CommandRunner
    sim_root: Path
    credentials: AdapterCredentials = field(default_factory=AdapterCredentials)
    command_timeout: float = 300.0
    clock: Callable[[], datetime] = utcnow


# --------------------------------------------------------------------------- adapter base


class BaseAdapter[RecordT: AdapterRecord](ABC):
    """One feed, one source. Subclasses set the class variables and implement two methods."""

    feed: ClassVar[Feed]
    scheme: ClassVar[str]
    source_kind: ClassVar[SourceKind]
    confidence: ClassVar[float]

    def __init__(self, source: SourceUri, context: AdapterContext) -> None:
        if source.scheme != self.scheme:
            raise AdapterError(
                AdapterErrorCode.UNSUPPORTED_SOURCE,
                f"{type(self).__name__} handles {self.scheme}://, not {source.scheme}://",
            )
        self.source = source
        self.context = context

    @abstractmethod
    def records(self) -> AsyncIterator[RecordT]:
        """Yield normalized records. Implemented as an async generator."""

    @abstractmethod
    async def probe(self) -> str:
        """Cheap connectivity check; return a detail string or raise :class:`AdapterError`."""

    def provenance(self) -> Provenance:
        return Provenance(
            adapter=self.scheme,
            source_kind=self.source_kind,
            source=self.source.redacted,
            fetched_at=self.context.clock(),
            confidence=self.confidence,
        )

    def error(self, code: AdapterErrorCode, message: str, **details: Any) -> AdapterError:
        return AdapterError(code, message, adapter=self.scheme, details=details)

    async def collect(self) -> list[RecordT]:
        items = [item async for item in self.records()]
        log.info(
            "adapter.collected",
            feed=self.feed.value,
            adapter=self.scheme,
            source_kind=self.source_kind.value,
            count=len(items),
        )
        return items

    async def health(self) -> AdapterHealth:
        try:
            detail, ok = await self.probe(), True
        except AdapterError as exc:
            detail, ok = f"{exc.code}: {exc.message}", False
        return AdapterHealth(
            feed=self.feed,
            adapter=self.scheme,
            source_kind=self.source_kind,
            source=self.source.redacted,
            ok=ok,
            detail=detail,
            checked_at=self.context.clock(),
        )

    def require_secret(self, secret: SecretStr | None, env_var: str) -> str:
        if secret is None or not secret.get_secret_value():
            raise self.error(
                AdapterErrorCode.MISSING_CREDENTIALS,
                f"{env_var} must be set for {self.scheme}://",
            )
        return secret.get_secret_value()

    def sim_path(self) -> Path:
        """Resolve a Mode A path, refusing anything outside ``<sim_root>/sim``."""
        sim_dir = (self.context.sim_root / "sim").resolve()
        candidate = (self.context.sim_root / self.source.target).resolve()
        if candidate != sim_dir and sim_dir not in candidate.parents:
            raise self.error(
                AdapterErrorCode.PATH_OUTSIDE_SIM_ROOT,
                f"{self.source.target!r} resolves outside {sim_dir}",
            )
        return candidate

    def __repr__(self) -> str:
        return f"<{type(self).__name__} {self.source.redacted}>"


type AdapterClass = type[BaseAdapter[Any]]
"""Any concrete adapter class (used by the registry)."""

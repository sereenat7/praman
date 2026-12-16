"""Phase 3 DTOs. Every finding carries evidence and a confidence in ``0.00-1.00``.

These are the records that L1/L2 activities hand to persistence. They hold
human-readable names only (FQDNs, product names, paths); database identifiers
never appear here, so the same objects can be shown in UI and exports.
"""

from __future__ import annotations

import ipaddress
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator

from adapters.base import ApiProtocol, normalise_hostname


class _Frozen(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Evidence(_Frozen):
    """One piece of raw supporting data for a finding."""

    source: str = Field(min_length=1)
    """Producer, e.g. ``bbot:crt``, ``urlscan:result``, ``waf_log``, ``spec:openapi``."""
    kind: str = Field(min_length=1)
    """What the value is, e.g. ``dns_name``, ``http_header``, ``certificate_san``."""
    value: str
    observed_at: AwareDatetime | None = None
    reference: str | None = None
    """Where an analyst can look it up: URL, file path or log request id."""

    @field_validator("value")
    @classmethod
    def _bounded(cls, value: str) -> str:
        # Evidence is stored in JSONB and shown in the UI drawer; keep it readable.
        return value if len(value) <= 2048 else value[:2045] + "..."

    @field_validator("observed_at")
    @classmethod
    def _utc(cls, value: datetime | None) -> datetime | None:
        return None if value is None else value.astimezone(UTC)


# --------------------------------------------------------------------------- L1 discovery


class DnsRecord(_Frozen):
    name: str
    record_type: str
    value: str

    @field_validator("name")
    @classmethod
    def _host(cls, value: str) -> str:
        return normalise_hostname(value)

    @field_validator("record_type")
    @classmethod
    def _upper(cls, value: str) -> str:
        return value.strip().upper()


class TlsCertificate(_Frozen):
    subject_cn: str | None = None
    sans: tuple[str, ...] = ()
    issuer: str | None = None
    not_before: AwareDatetime | None = None
    not_after: AwareDatetime | None = None
    serial: str | None = None
    source: str

    @field_validator("sans")
    @classmethod
    def _sans(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(sorted({v.strip().lower().rstrip(".") for v in value if v.strip()}))


class PortObservation(_Frozen):
    """An open port reported by a passive dataset (never by our own probe)."""

    ip: str
    port: int = Field(ge=1, le=65535)
    transport: str = "tcp"
    banner: str | None = None
    product: str | None = None
    source: str


class AsnInfo(_Frozen):
    number: str
    org: str | None = None
    country: str | None = None
    subnet: str | None = None

    @field_validator("number")
    @classmethod
    def _asn(cls, value: str) -> str:
        digits = value.strip().upper().removeprefix("AS")
        if not digits.isdigit():
            raise ValueError(f"invalid ASN: {value!r}")
        return f"AS{int(digits)}"


class HostObservation(_Frozen):
    """Everything passive sources said about one hostname during a run."""

    fqdn: str
    sources: tuple[str, ...]
    records: tuple[DnsRecord, ...] = ()
    certificates: tuple[TlsCertificate, ...] = ()
    ports: tuple[PortObservation, ...] = ()
    urls: tuple[str, ...] = ()
    """Historical and archived URLs seen for this host (wayback, urlscan)."""
    tags: tuple[str, ...] = ()
    """Producer tags, e.g. BBOT ``cdn-cloudflare``, ``cloud-amazon``, ``in-scope``."""
    asns: tuple[AsnInfo, ...] = ()
    azure_tenant_ids: tuple[str, ...] = ()
    evidence: tuple[Evidence, ...] = ()

    @field_validator("fqdn")
    @classmethod
    def _host(cls, value: str) -> str:
        return normalise_hostname(value)

    @property
    def ip_addresses(self) -> tuple[str, ...]:
        return tuple(
            sorted({r.value for r in self.records if r.record_type in {"A", "AAAA"}}, key=_ip_key)
        )


def _ip_key(value: str) -> tuple[int, int]:
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return (9, 0)
    return (addr.version, int(addr))


# --------------------------------------------------------------------------- T1.2 infrastructure


class DnsSecurity(_Frozen):
    """Email/DNS security posture records (PRD T1.2)."""

    spf: str | None = None
    dmarc: str | None = None
    dmarc_policy: str | None = None
    bimi: str | None = None
    tls_rpt: str | None = None
    mta_sts: str | None = None
    caa: tuple[str, ...] = ()
    mx: tuple[str, ...] = ()


class IpProfile(_Frozen):
    address: str
    version: int
    asn: AsnInfo | None = None
    cloud_provider: str | None = None
    cdn: str | None = None
    ports: tuple[PortObservation, ...] = ()

    @field_validator("address")
    @classmethod
    def _ip(cls, value: str) -> str:
        return str(ipaddress.ip_address(value))


class InfraProfile(_Frozen):
    fqdn: str
    ips: tuple[IpProfile, ...] = ()
    cnames: tuple[str, ...] = ()
    cdn: str | None = None
    waf: str | None = None
    cloud_provider: str | None = None
    dns_security: DnsSecurity | None = None
    certificates: tuple[TlsCertificate, ...] = ()
    evidence: tuple[Evidence, ...] = ()


# --------------------------------------------------------------------------- T1.3 attribution


class SignalKind(StrEnum):
    """Independent evidence that a host belongs to the bank (combined by noisy-OR)."""

    REGISTERED_DOMAIN = "registered_domain"
    CERT_SAN_SHARED = "cert_san_shared"
    AZURE_TENANT = "azure_tenant"
    WHOIS_ORG = "whois_org"
    SHARED_INFRASTRUCTURE = "shared_infrastructure"
    AFFILIATE = "affiliate"
    DOM_SIMILARITY = "dom_similarity"
    CODE_OR_EMAIL_MENTION = "code_or_email_mention"


class AttributionSignal(_Frozen):
    kind: SignalKind
    weight: float = Field(ge=0.0, le=1.0)
    evidence: Evidence


class Attribution(_Frozen):
    fqdn: str
    in_cmdb: bool
    is_shadow: bool
    confidence: float = Field(ge=0.0, le=1.0)
    signals: tuple[AttributionSignal, ...]
    cmdb_application: str | None = None
    business_unit: str | None = None

    @property
    def primary_source(self) -> str | None:
        if not self.signals:
            return None
        return max(self.signals, key=lambda s: s.weight).kind.value


# --------------------------------------------------------------------------- T3.1 technology


class ArchivedScript(_Frozen):
    url: str
    content: str | None = None
    sha256: str | None = None


class CapturedResponse(_Frozen):
    """An HTTP response captured by a third party (urlscan.io, Wayback) or, for the
    lab scope only, fetched by praman. Fingerprinting runs offline on these."""

    url: str
    fqdn: str
    captured_at: AwareDatetime
    source: str
    status: int | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    body: str = ""
    scripts: tuple[ArchivedScript, ...] = ()
    reference: str | None = None

    @field_validator("fqdn")
    @classmethod
    def _host(cls, value: str) -> str:
        return normalise_hostname(value)

    @field_validator("headers")
    @classmethod
    def _lower(cls, value: dict[str, str]) -> dict[str, str]:
        return {k.lower(): v for k, v in value.items()}


class TechCategory(StrEnum):
    """PRD T3.1 categories."""

    EDGE_SERVER = "edge_server"
    WAF = "waf"
    CDN = "cdn"
    FRONTEND_FRAMEWORK = "frontend_framework"
    JS_LIBRARY = "js_library"
    CMS = "cms"
    LANGUAGE_RUNTIME = "language_runtime"
    WEB_FRAMEWORK = "web_framework"
    OS = "os"
    DATABASE = "database"
    CLOUD_SERVICE = "cloud_service"
    LIBRARY = "library"
    OTHER = "other"


class TechFinding(_Frozen):
    fqdn: str
    category: TechCategory
    product: str = Field(min_length=1)
    version: str | None = None
    confidence: float = Field(ge=0.40, le=1.0)
    source_layer: str
    evidence: tuple[Evidence, ...] = Field(min_length=1)
    vulnerable_hint: dict[str, Any] | None = None
    """retire.js advisory data, kept for Phase 4 CVE mapping; never a verdict."""

    @field_validator("fqdn")
    @classmethod
    def _host(cls, value: str) -> str:
        return normalise_hostname(value)

    @property
    def identity(self) -> tuple[str, str, str]:
        return (self.fqdn, self.product.strip().lower(), (self.version or "").strip().lower())


# --------------------------------------------------------------------------- T2.2 APIs


class ApiOperation(_Frozen):
    host: str
    protocol: ApiProtocol
    method: str
    path: str
    """Templated path, parameters written as ``{name}``."""
    operation_id: str | None = None

    @field_validator("host")
    @classmethod
    def _host(cls, value: str) -> str:
        return normalise_hostname(value)

    @field_validator("method")
    @classmethod
    def _method(cls, value: str) -> str:
        return value.strip().upper()


class ObservedOperation(_Frozen):
    """A templated operation seen in runtime traffic, with response statistics."""

    operation: ApiOperation
    hits: int = Field(ge=1)
    success_hits: int = Field(ge=0)
    statuses: tuple[int, ...]
    auth_present_hits: int = Field(ge=0)
    first_seen: AwareDatetime
    last_seen: AwareDatetime
    sample_paths: tuple[str, ...]
    request_ids: tuple[str, ...] = ()


class ApiInventoryItem(_Frozen):
    name: str
    asset_fqdn: str
    protocol: ApiProtocol
    base_path: str
    version: str | None = None
    auth_type: str | None = None
    exposure: str
    is_documented: bool
    is_shadow: bool
    operations: tuple[ApiOperation, ...] = ()
    confidence: float = Field(ge=0.0, le=1.0)
    evidence: tuple[Evidence, ...] = ()


class ShadowApiFinding(_Frozen):
    """An operation answered successfully at runtime that no documented spec declares."""

    asset_fqdn: str
    protocol: ApiProtocol
    method: str
    path: str
    hits: int
    success_hits: int
    statuses: tuple[int, ...]
    auth_present_ratio: float = Field(ge=0.0, le=1.0)
    first_seen: AwareDatetime
    last_seen: AwareDatetime
    found_in_code: bool = False
    confidence: float = Field(ge=0.0, le=1.0)
    evidence: tuple[Evidence, ...] = Field(min_length=1)

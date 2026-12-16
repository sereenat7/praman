"""T1.1 BBOT passive discovery: building the gated invocation and parsing its events.

BBOT runs as ``bbot -t <domain> -p subdomain-enum -m <passive modules> -rf passive
--no-deps --strict-scope -om json``. ``-rf passive`` makes BBOT itself drop every
module not flagged passive, and the TARGET_POLICY gate re-checks the argv
before the process starts.

The JSON output module writes one event per line. The parser keeps the event
types that feed T1.1-T1.3 and folds them into one :class:`HostObservation` per
hostname, with the raw event as evidence.
"""

from __future__ import annotations

import ipaddress
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

import yaml

from adapters.base import normalise_hostname
from intel.models import (
    AsnInfo,
    DnsRecord,
    Evidence,
    HostObservation,
    PortObservation,
)
from workers.policy_gate import BbotInvocation, BbotRules

DEFAULT_PRESETS: Final = ("subdomain-enum",)
"""``subdomain-enum`` + ``-rf passive`` = every passive subdomain source BBOT has."""

EXTRA_PASSIVE_MODULES: Final = (
    # T1.2 infrastructure from passive datasets.
    "asn",
    "internetdb",
    "dnsbimi",
    "dnstlsrpt",
    "dnscaa",
    # T1.1 historical URLs / portals.
    "wayback",
    "urlscan",
    # T1.3 attribution signals.
    "affiliates",
    "azure_tenant",
    "azure_realm",
    "emailformat",
    "github_org",
    "code_repository",
)

API_KEY_FIELDS: Final = ("api_key", "username", "password", "secret", "token")

KEPT_EVENT_TYPES: Final = frozenset(
    {
        "DNS_NAME",
        "DNS_NAME_UNRESOLVED",
        "IP_ADDRESS",
        "ASN",
        "OPEN_TCP_PORT",
        "TECHNOLOGY",
        "URL_UNVERIFIED",
        "URL",
        "RAW_DNS_RECORD",
        "AZURE_TENANT",
        "EMAIL_ADDRESS",
        "CODE_REPOSITORY",
        "FINDING",
    }
)


@dataclass(frozen=True)
class BbotSecrets:
    """Per-module credentials loaded from the mounted secrets file."""

    overrides: tuple[tuple[str, str], ...] = ()

    @property
    def configured_modules(self) -> tuple[str, ...]:
        return tuple(sorted({key.split(".")[1] for key, _ in self.overrides}))


def load_bbot_secrets(path: Path | None, *, allowlist: Iterable[str]) -> BbotSecrets:
    """Turn ``bbot_secrets.yml`` into ``-c modules.<m>.<field>=<value>`` pairs.

    Only modules on the passive allowlist and only credential fields are kept,
    so the file cannot be used to smuggle other BBOT configuration past the gate.
    A missing file means "no keys": keyless modules still run.
    """
    if path is None or not path.exists():
        return BbotSecrets()
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    modules = data.get("modules") if isinstance(data, Mapping) else None
    if not isinstance(modules, Mapping):
        return BbotSecrets()
    allowed = set(allowlist)
    overrides: list[tuple[str, str]] = []
    for module, settings in sorted(modules.items()):
        if module not in allowed or not isinstance(settings, Mapping):
            continue
        for key in API_KEY_FIELDS:
            value = settings.get(key)
            if isinstance(value, str) and value.strip():
                overrides.append((f"modules.{module}.{key}", value.strip()))
    return BbotSecrets(overrides=tuple(overrides))


def build_invocation(
    domains: Sequence[str],
    *,
    rules: BbotRules,
    output_dir: str,
    scan_name: str,
    secrets: BbotSecrets = BbotSecrets(),
) -> BbotInvocation:
    """The passive BBOT command for ``domains``. Modules outside the allowlist are dropped."""
    modules = tuple(m for m in EXTRA_PASSIVE_MODULES if m in rules.passive_module_allowlist)
    presets = tuple(p for p in DEFAULT_PRESETS if p in rules.allowed_presets)
    return BbotInvocation(
        targets=tuple(domains),
        presets=presets,
        modules=modules,
        require_flags=("passive",),
        config=secrets.overrides,
        output_modules=("json",),
        output_dir=output_dir,
        scan_name=scan_name,
        strict_scope=True,
        no_deps=True,
    )


def redacted_argv(argv: Sequence[str]) -> list[str]:
    """argv safe for logs: credential overrides replaced by ``***``."""
    out: list[str] = []
    for item in argv:
        key, sep, _value = item.partition("=")
        if sep and key.startswith("modules.") and key.rsplit(".", 1)[-1] in API_KEY_FIELDS:
            out.append(f"{key}=***")
        else:
            out.append(item)
    return out


def output_file(output_dir: Path, scan_name: str) -> Path:
    """Where BBOT's ``json`` output module writes the NDJSON event stream."""
    return output_dir / scan_name / "output.json"


# --------------------------------------------------------------------------- parsing


@dataclass
class _HostAcc:
    sources: set[str] = field(default_factory=set)
    records: set[tuple[str, str]] = field(default_factory=set)
    ports: dict[tuple[str, int], PortObservation] = field(default_factory=dict)
    urls: set[str] = field(default_factory=set)
    tags: set[str] = field(default_factory=set)
    asns: dict[str, AsnInfo] = field(default_factory=dict)
    tenants: set[str] = field(default_factory=set)
    evidence: list[Evidence] = field(default_factory=list)


@dataclass(frozen=True)
class BbotParseResult:
    hosts: tuple[HostObservation, ...]
    technologies: tuple[tuple[str, str, Evidence], ...]
    """(fqdn, technology string, evidence) from passive TECHNOLOGY events (e.g. InternetDB CPEs)."""
    emails: tuple[str, ...]
    code_repositories: tuple[str, ...]
    findings: tuple[Evidence, ...]
    skipped_events: int


def parse_events(
    events: Iterable[Mapping[str, Any]], *, root_domains: Sequence[str]
) -> BbotParseResult:
    """Fold BBOT events into per-host observations."""
    roots = tuple(normalise_hostname(d) for d in root_domains)
    hosts: dict[str, _HostAcc] = defaultdict(_HostAcc)
    ip_asn: dict[str, AsnInfo] = {}
    technologies: list[tuple[str, str, Evidence]] = []
    emails: set[str] = set()
    repos: set[str] = set()
    findings: list[Evidence] = []
    skipped = 0

    for event in events:
        etype = str(event.get("type", ""))
        if etype not in KEPT_EVENT_TYPES:
            skipped += 1
            continue
        module = str(event.get("module") or "bbot")
        source = f"bbot:{module}"
        when = _timestamp(event.get("timestamp"))
        data = event.get("data")
        tags = {str(t) for t in event.get("tags") or []}

        if etype in {"DNS_NAME", "DNS_NAME_UNRESOLVED"} and isinstance(data, str):
            host = _host_or_none(data)
            if host is None:
                skipped += 1
                continue
            acc = hosts[host]
            acc.sources.add(source)
            acc.tags |= tags
            if _in_roots(host, roots) and "in-scope" not in tags:
                acc.tags.add("in-scope")
            for rtype, values in (event.get("dns_children") or {}).items():
                for value in values or []:
                    acc.records.add((str(rtype).upper(), str(value).rstrip(".")))
            acc.evidence.append(
                Evidence(source=source, kind="dns_name", value=host, observed_at=when)
            )
        elif etype == "ASN" and isinstance(data, Mapping):
            info = _asn(data)
            if info is not None and info.subnet:
                ip_asn[info.subnet] = info
        elif etype == "IP_ADDRESS" and isinstance(data, str):
            parent = _host_or_none(str(event.get("host") or ""))
            if parent and parent != data:
                hosts[parent].records.add(("A" if ":" not in data else "AAAA", data))
        elif etype == "OPEN_TCP_PORT" and isinstance(data, str):
            host_part, _, port = data.rpartition(":")
            host_part = host_part.strip("[]")
            if not port.isdigit():
                skipped += 1
                continue
            target = _host_or_none(host_part) or _host_or_none(str(event.get("host") or ""))
            ip = (
                host_part
                if _is_ip(host_part)
                else next(iter(event.get("resolved_hosts") or []), None)
            )
            if target is None or ip is None:
                skipped += 1
                continue
            obs = PortObservation(ip=str(ip), port=int(port), source=source)
            hosts[target].ports[(obs.ip, obs.port)] = obs
            hosts[target].sources.add(source)
        elif etype == "TECHNOLOGY" and isinstance(data, Mapping):
            host = _host_or_none(str(data.get("host") or event.get("host") or ""))
            tech = str(data.get("technology") or "").strip()
            if host and tech:
                technologies.append(
                    (host, tech, Evidence(source=source, kind="passive_technology", value=tech,
                                          observed_at=when))
                )  # fmt: skip
        elif etype in {"URL_UNVERIFIED", "URL"} and isinstance(data, str):
            host = _host_or_none(str(event.get("host") or "")) or _host_of_url(data)
            if host:
                hosts[host].urls.add(data)
                hosts[host].sources.add(source)
        elif etype == "RAW_DNS_RECORD" and isinstance(data, Mapping):
            host = _host_or_none(str(data.get("host") or event.get("host") or ""))
            rtype = str(data.get("type") or "").upper()
            answer = str(data.get("answer") or "").strip()
            if host and rtype and answer:
                hosts[host].records.add((rtype, answer.strip('"')))
                hosts[host].sources.add(source)
        elif etype == "AZURE_TENANT" and isinstance(data, Mapping):
            for domain in data.get("domains") or []:
                host = _host_or_none(str(domain))
                if host:
                    for tenant in data.get("tenant-ids") or data.get("tenant_ids") or []:
                        hosts[host].tenants.add(str(tenant))
        elif etype == "EMAIL_ADDRESS" and isinstance(data, str):
            emails.add(data.lower())
        elif etype == "CODE_REPOSITORY" and isinstance(data, Mapping) and data.get("url"):
            repos.add(str(data["url"]))
        elif etype == "FINDING" and isinstance(data, Mapping):
            findings.append(
                Evidence(source=source, kind="passive_finding",
                         value=str(data.get("description") or ""), observed_at=when,
                         reference=str(data.get("host") or "") or None)
            )  # fmt: skip

    for acc in hosts.values():
        for rtype, value in acc.records:
            if rtype in {"A", "AAAA"} and _is_ip(value):
                info = _asn_for_ip(value, ip_asn)
                if info is not None:
                    acc.asns[info.number] = info

    observations = tuple(
        HostObservation(
            fqdn=host,
            sources=tuple(sorted(acc.sources)) or ("bbot",),
            records=tuple(
                DnsRecord(name=host, record_type=rtype, value=value)
                for rtype, value in sorted(acc.records)
            ),
            ports=tuple(sorted(acc.ports.values(), key=lambda p: (p.ip, p.port))),
            urls=tuple(sorted(acc.urls))[:200],
            tags=tuple(sorted(acc.tags)),
            asns=tuple(sorted(acc.asns.values(), key=lambda a: a.number)),
            azure_tenant_ids=tuple(sorted(acc.tenants)),
            evidence=tuple(acc.evidence[:20]),
        )
        for host, acc in sorted(hosts.items())
    )
    return BbotParseResult(
        hosts=observations,
        technologies=tuple(technologies),
        emails=tuple(sorted(emails)),
        code_repositories=tuple(sorted(repos)),
        findings=tuple(findings),
        skipped_events=skipped,
    )


# --------------------------------------------------------------------------- helpers


def _timestamp(value: Any) -> datetime | None:
    if isinstance(value, int | float):
        return datetime.fromtimestamp(float(value), tz=UTC)
    if isinstance(value, str) and value:
        try:
            parsed = datetime.fromisoformat(value)
        except ValueError:
            return None
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    return None


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _host_or_none(value: str) -> str | None:
    value = value.strip().strip("[]")
    if not value or _is_ip(value):
        return None
    try:
        return normalise_hostname(value)
    except ValueError:
        return None


def _host_of_url(url: str) -> str | None:
    rest = url.split("://", 1)[-1]
    return _host_or_none(rest.split("/", 1)[0].split(":", 1)[0])


def _in_roots(host: str, roots: Sequence[str]) -> bool:
    return any(host == r or host.endswith("." + r) for r in roots)


def _asn(data: Mapping[str, Any]) -> AsnInfo | None:
    number = data.get("asn")
    if number in (None, "", 0, "0"):
        return None
    try:
        return AsnInfo(
            number=str(number),
            org=_opt(data.get("name") or data.get("description")),
            country=_opt(data.get("country")),
            subnet=_opt(data.get("subnet")),
        )
    except ValueError:
        return None


def _asn_for_ip(ip: str, table: Mapping[str, AsnInfo]) -> AsnInfo | None:
    addr = ipaddress.ip_address(ip)
    best: tuple[int, AsnInfo] | None = None
    for subnet, info in table.items():
        try:
            net = ipaddress.ip_network(subnet, strict=False)
        except ValueError:
            continue
        if (
            addr.version == net.version
            and addr in net
            and (best is None or net.prefixlen > best[0])
        ):
            best = (net.prefixlen, info)
    return best[1] if best else None


def _opt(value: Any) -> str | None:
    text = str(value).strip() if value is not None else ""
    return text or None

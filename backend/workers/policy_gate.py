"""TARGET_POLICY enforcement gate (L0).

Every BBOT, URLScan.io, Nuclei and lab HTTP-fetch invocation is evaluated here
before it runs.
The gate is deny-by-default:

* A target that matches no scope in ``infra/target_policy.yml`` is rejected.
* A scope marked ``passive_only`` (always the case for ``au.bank.in``) only
  accepts BBOT runs that carry ``-rf passive`` and request nothing but
  allow-listed passive modules, flags and presets. Nuclei and URLScan.io
  submissions (which make urlscan.io actively fetch the target) are refused.
* The ``PASSIVE_ONLY=true`` environment switch forces every scope to
  passive-only, regardless of the policy file.
* Nuclei additionally requires the scope to list ``nuclei`` as an allowed tool
  and the current time to fall inside an authorized window.
* ``http_fetch`` (praman requesting a page itself, used to fingerprint the lab)
  follows the same rules as Nuclei: never on a passive-only scope, never while
  ``PASSIVE_ONLY=true``, and only inside an authorized window.

Each decision, allow or deny, is written to the append-only ``audit_logs``
ledger by :meth:`PolicyGate.enforce_bbot` / :meth:`PolicyGate.enforce_nuclei` /
:meth:`PolicyGate.enforce_urlscan`.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

# Domains that are passive-only in every mode. The policy file cannot relax this.
ALWAYS_PASSIVE_DOMAINS: tuple[str, ...] = ("au.bank.in",)

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


class Tool(StrEnum):
    """Scanners whose execution is governed by the gate."""

    BBOT = "bbot"
    URLSCAN = "urlscan"
    NUCLEI = "nuclei"
    HTTP_FETCH = "http_fetch"
    INTEL_FEED = "intel_feed"
    WEBHOOK = "webhook"
    """praman sends its own HTTP request to the target (lab fingerprinting only)."""


ACTIVE_TOOLS: frozenset[Tool] = frozenset({Tool.NUCLEI, Tool.HTTP_FETCH})
"""Tools that send traffic to the target itself. Forbidden on passive-only scopes."""


class UrlscanOperation(StrEnum):
    """URLScan.io operations. ``search`` reads existing results; ``submit`` makes
    urlscan.io crawl the target and is therefore active."""

    SEARCH = "search"
    SUBMIT = "submit"


class ViolationCode(StrEnum):
    """Machine-readable reason a gated action was refused."""

    INVALID_TARGET = "INVALID_TARGET"
    OUT_OF_SCOPE = "OUT_OF_SCOPE"
    TOOL_NOT_ALLOWED = "TOOL_NOT_ALLOWED"
    PASSIVE_ONLY_TARGET = "PASSIVE_ONLY_TARGET"
    GLOBAL_PASSIVE_ONLY = "GLOBAL_PASSIVE_ONLY"
    MISSING_REQUIRED_FLAG = "MISSING_REQUIRED_FLAG"
    ACTIVE_FLAG = "ACTIVE_FLAG"
    ACTIVE_MODULE = "ACTIVE_MODULE"
    PRESET_NOT_ALLOWED = "PRESET_NOT_ALLOWED"
    CONFIG_NOT_ALLOWED = "CONFIG_NOT_ALLOWED"
    DEADLY_MODULES = "DEADLY_MODULES"
    UNKNOWN_OPTION = "UNKNOWN_OPTION"
    OUTSIDE_AUTHORIZED_WINDOW = "OUTSIDE_AUTHORIZED_WINDOW"
    INTEL_SOURCE_NOT_ALLOWED = "INTEL_SOURCE_NOT_ALLOWED"
    WEBHOOK_NOT_ALLOWED = "WEBHOOK_NOT_ALLOWED"


class PolicyConfigurationError(Exception):
    """The policy file is missing, malformed or breaks a hard invariant."""


class PolicyViolationError(Exception):
    """A gated action breaks TARGET_POLICY and must not run."""

    def __init__(
        self,
        code: ViolationCode,
        message: str,
        *,
        tool: Tool,
        targets: Sequence[str] = (),
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(f"[{code}] {message}")
        self.code = code
        self.message = message
        self.tool = tool
        self.targets = tuple(targets)
        self.details = details or {}


# --------------------------------------------------------------------------- policy schema


class AuthorizedWindow(BaseModel):
    """A closed time interval during which non-passive tooling is permitted."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    start: datetime
    end: datetime

    @model_validator(mode="after")
    def _ordered_and_aware(self) -> AuthorizedWindow:
        if self.start.tzinfo is None or self.end.tzinfo is None:
            raise ValueError("authorized window timestamps must include a timezone")
        if self.end <= self.start:
            raise ValueError("authorized window end must be after start")
        return self

    def contains(self, moment: datetime) -> bool:
        return self.start <= moment <= self.end


class ScopeRule(BaseModel):
    """One authorized target scope."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str = Field(min_length=1)
    description: str = ""
    domains: tuple[str, ...] = ()
    include_subdomains: bool = True
    cidrs: tuple[str, ...] = ()
    passive_only: bool = True
    allowed_tools: tuple[Tool, ...] = ()
    always_authorized: bool = False
    authorized_windows: tuple[AuthorizedWindow, ...] = ()

    @field_validator("domains")
    @classmethod
    def _normalise_domains(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        normalised = []
        for raw in value:
            host = normalise_hostname(raw)
            if host is None:
                raise ValueError(f"invalid scope domain: {raw!r}")
            normalised.append(host)
        return tuple(normalised)

    @field_validator("cidrs")
    @classmethod
    def _validate_cidrs(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        for raw in value:
            ipaddress.ip_network(raw, strict=False)
        return value

    @model_validator(mode="after")
    def _require_selector(self) -> ScopeRule:
        if not self.domains and not self.cidrs:
            raise ValueError(f"scope {self.name!r} must define at least one domain or CIDR")
        return self

    @property
    def networks(self) -> tuple[IPNetwork, ...]:
        return tuple(ipaddress.ip_network(c, strict=False) for c in self.cidrs)

    def matches_host(self, host: str) -> bool:
        for domain in self.domains:
            if host == domain:
                return True
            if self.include_subdomains and host.endswith("." + domain):
                return True
        return False

    def matches_network(self, network: IPNetwork) -> bool:
        return any(
            network.version == scope_net.version and network.subnet_of(scope_net)  # type: ignore[arg-type]
            for scope_net in self.networks
        )

    def is_authorized_at(self, moment: datetime) -> bool:
        if self.always_authorized:
            return True
        return any(window.contains(moment) for window in self.authorized_windows)


class BbotRules(BaseModel):
    """Allow/deny lists applied to BBOT runs that touch a passive-only scope."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    required_flags: frozenset[str] = frozenset({"passive"})
    allowed_flags: frozenset[str] = frozenset({"passive"})
    allowed_presets: frozenset[str] = frozenset()
    passive_module_allowlist: frozenset[str] = frozenset()
    denied_flags: frozenset[str] = frozenset()
    denied_presets: frozenset[str] = frozenset()
    denied_modules: frozenset[str] = frozenset()
    denied_config_prefixes: tuple[str, ...] = ()

    @model_validator(mode="after")
    def _no_overlap(self) -> BbotRules:
        overlap = self.passive_module_allowlist & self.denied_modules
        if overlap:
            raise ValueError(f"modules both allow-listed and denied: {sorted(overlap)}")
        flag_overlap = self.allowed_flags & self.denied_flags
        if flag_overlap:
            raise ValueError(f"flags both allowed and denied: {sorted(flag_overlap)}")
        preset_overlap = self.allowed_presets & self.denied_presets
        if preset_overlap:
            raise ValueError(f"presets both allowed and denied: {sorted(preset_overlap)}")
        return self


class TargetPolicy(BaseModel):
    """Parsed ``infra/target_policy.yml``."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    version: int = Field(ge=1)
    policy_name: str = Field(min_length=1)
    default_action: str = Field(pattern="^deny$")
    scopes: tuple[ScopeRule, ...] = Field(min_length=1)
    bbot: BbotRules

    @model_validator(mode="after")
    def _enforce_invariants(self) -> TargetPolicy:
        names = [s.name for s in self.scopes]
        if len(names) != len(set(names)):
            raise ValueError("scope names must be unique")
        for protected in ALWAYS_PASSIVE_DOMAINS:
            for scope in self.scopes:
                covers = any(
                    protected == d or protected.endswith("." + d) or d.endswith("." + protected)
                    for d in scope.domains
                )
                if covers and not scope.passive_only:
                    raise ValueError(
                        f"scope {scope.name!r} covers {protected} but is not passive_only; "
                        f"{protected} is passive-only in every mode"
                    )
                for tool in sorted(ACTIVE_TOOLS & set(scope.allowed_tools)):
                    if covers:
                        raise ValueError(
                            f"scope {scope.name!r} may not allow {tool.value} on {protected}"
                        )
        return self


@dataclass(frozen=True)
class LoadedPolicy:
    """A validated policy plus a stable hash recorded on every ``scan_runs`` row."""

    policy: TargetPolicy
    policy_hash: str
    source_path: Path


def compute_policy_hash(policy: TargetPolicy) -> str:
    """SHA-256 of the canonical JSON form; insensitive to YAML formatting/comments."""
    canonical = json.dumps(
        policy.model_dump(mode="json"), sort_keys=True, separators=(",", ":"), default=sorted
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def load_target_policy(path: Path) -> LoadedPolicy:
    """Read, validate and hash a TARGET_POLICY file."""
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise PolicyConfigurationError(f"TARGET_POLICY file not found: {path}") from exc
    except yaml.YAMLError as exc:
        raise PolicyConfigurationError(f"TARGET_POLICY file is not valid YAML: {exc}") from exc
    if not isinstance(raw, dict):
        raise PolicyConfigurationError("TARGET_POLICY root must be a mapping")
    try:
        policy = TargetPolicy.model_validate(raw)
    except ValidationError as exc:
        raise PolicyConfigurationError(f"TARGET_POLICY failed validation: {exc}") from exc
    return LoadedPolicy(policy=policy, policy_hash=compute_policy_hash(policy), source_path=path)


# --------------------------------------------------------------------------- target parsing


def normalise_hostname(raw: str) -> str | None:
    """Lower-case, strip wildcard/trailing dot and IDNA-encode a hostname.

    Returns ``None`` when the value is not a syntactically valid hostname.
    """
    host = raw.strip().lower().rstrip(".")
    if host.startswith("*."):
        host = host[2:]
    if not host or len(host) > 253:
        return None
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    labels = host.split(".")
    for label in labels:
        if not label or len(label) > 63:
            return None
        if label.startswith("-") or label.endswith("-"):
            return None
        if not all(c.isalnum() or c in "-_" for c in label):
            return None
    return host


@dataclass(frozen=True)
class ParsedTarget:
    """A scanner target reduced to the host or network the policy reasons about."""

    raw: str
    host: str | None = None
    network: IPNetwork | None = None


def parse_target(raw: str) -> ParsedTarget:
    """Parse a BBOT/Nuclei/URLScan target string (domain, URL, email, IP, CIDR)."""
    value = raw.strip()
    if not value:
        raise ValueError("empty target")

    # Network forms first: bare IP, CIDR, bracketed IPv6.
    candidate = value.strip("[]")
    try:
        return ParsedTarget(raw=raw, network=ipaddress.ip_network(candidate, strict=False))
    except ValueError:
        pass

    if "://" in value:
        parts = urlsplit(value)
        hostname = parts.hostname
        if not hostname:
            raise ValueError(f"URL target without host: {raw!r}")
        value = hostname
    elif "@" in value:
        value = value.rsplit("@", 1)[1]
    elif ":" in value and value.count(":") == 1:
        host_part, _, port = value.partition(":")
        if port.isdigit():
            value = host_part

    try:
        return ParsedTarget(raw=raw, network=ipaddress.ip_network(value.strip("[]"), strict=False))
    except ValueError:
        pass

    host = normalise_hostname(value)
    if host is None:
        raise ValueError(f"unrecognised target: {raw!r}")
    return ParsedTarget(raw=raw, host=host)


# --------------------------------------------------------------------------- BBOT invocation


@dataclass(frozen=True)
class BbotInvocation:
    """Structured BBOT command. Workers build argv only through :meth:`to_argv`."""

    targets: tuple[str, ...]
    modules: tuple[str, ...] = ()
    flags: tuple[str, ...] = ()
    require_flags: tuple[str, ...] = ("passive",)
    exclude_flags: tuple[str, ...] = ()
    exclude_modules: tuple[str, ...] = ()
    presets: tuple[str, ...] = ()
    config: tuple[tuple[str, str], ...] = ()
    whitelist: tuple[str, ...] = ()
    blacklist: tuple[str, ...] = ()
    output_modules: tuple[str, ...] = ("json",)
    output_dir: str | None = None
    scan_name: str | None = None
    allow_deadly: bool = False
    strict_scope: bool = True
    no_deps: bool = True
    config_files: tuple[str, ...] = ()
    extra_switches: tuple[str, ...] = ()

    def to_argv(self, executable: str = "bbot") -> list[str]:
        argv = [executable, "-t", *self.targets]
        if self.whitelist:
            argv += ["-w", *self.whitelist]
        if self.blacklist:
            argv += ["-b", *self.blacklist]
        if self.presets:
            argv += ["-p", *self.presets]
        if self.modules:
            argv += ["-m", *self.modules]
        if self.exclude_modules:
            argv += ["-em", *self.exclude_modules]
        if self.flags:
            argv += ["-f", *self.flags]
        if self.require_flags:
            argv += ["-rf", *self.require_flags]
        if self.exclude_flags:
            argv += ["-ef", *self.exclude_flags]
        config_items = [f"{k}={v}" for k, v in self.config] + list(self.config_files)
        if config_items:
            argv += ["-c", *config_items]
        if self.output_modules:
            argv += ["-om", *self.output_modules]
        if self.output_dir:
            argv += ["-o", self.output_dir]
        if self.scan_name:
            argv += ["-n", self.scan_name]
        if self.strict_scope:
            argv.append("--strict-scope")
        if self.allow_deadly:
            argv.append("--allow-deadly")
        if self.no_deps:
            argv.append("--no-deps")
        argv += list(self.extra_switches)
        argv += ["--yes", "--silent"]
        return argv


# BBOT 2.x CLI options. Options mapped to a field consume one or more values.
_BBOT_MULTI_VALUE_OPTIONS: dict[str, str] = {
    "-t": "targets",
    "--targets": "targets",
    "-w": "whitelist",
    "--whitelist": "whitelist",
    "-b": "blacklist",
    "--blacklist": "blacklist",
    "-p": "presets",
    "--preset": "presets",
    "-m": "modules",
    "--modules": "modules",
    "-em": "exclude_modules",
    "--exclude-modules": "exclude_modules",
    "-f": "flags",
    "--flags": "flags",
    "-rf": "require_flags",
    "--require-flags": "require_flags",
    "-ef": "exclude_flags",
    "--exclude-flags": "exclude_flags",
    "-c": "config",
    "--config": "config",
    "-om": "output_modules",
    "--output-modules": "output_modules",
}
_BBOT_SINGLE_VALUE_OPTIONS: dict[str, str] = {
    "-o": "output_dir",
    "--output-dir": "output_dir",
    "-n": "scan_name",
    "--name": "scan_name",
}
# Switches that do not change what is sent to targets.
_BBOT_SAFE_SWITCHES: frozenset[str] = frozenset(
    {
        "-y",
        "--yes",
        "-s",
        "--silent",
        "-v",
        "--verbose",
        "-d",
        "--debug",
        "--json",
        "--brief",
        "--no-deps",
        "--ignore-failed-deps",
        "--strict-scope",
        "--dry-run",
    }
)
_BBOT_DEADLY_SWITCHES: frozenset[str] = frozenset({"--allow-deadly"})


def _split_values(values: Iterable[str]) -> list[str]:
    out: list[str] = []
    for value in values:
        out.extend(v for v in value.split(",") if v)
    return out


def parse_bbot_argv(argv: Sequence[str]) -> BbotInvocation:
    """Parse a BBOT argv (with or without the executable) into a :class:`BbotInvocation`.

    Unknown options raise :class:`PolicyViolationError` so that new or unexpected
    CLI surface can never bypass the gate.
    """
    tokens = list(argv)
    if tokens and not tokens[0].startswith("-"):
        tokens = tokens[1:]

    multi: dict[str, list[str]] = {name: [] for name in set(_BBOT_MULTI_VALUE_OPTIONS.values())}
    single: dict[str, str | None] = {"output_dir": None, "scan_name": None}
    allow_deadly = False
    strict_scope = False
    no_deps = False
    switches: list[str] = []
    require_flags_given = False

    i = 0
    while i < len(tokens):
        arg = tokens[i]
        option, eq, inline_value = arg.partition("=") if arg.startswith("--") else (arg, "", "")
        if option in _BBOT_MULTI_VALUE_OPTIONS:
            field_name = _BBOT_MULTI_VALUE_OPTIONS[option]
            if field_name == "require_flags":
                require_flags_given = True
            values: list[str] = [inline_value] if eq else []
            i += 1
            while i < len(tokens) and not tokens[i].startswith("-"):
                values.append(tokens[i])
                i += 1
            if not values:
                raise PolicyViolationError(
                    ViolationCode.UNKNOWN_OPTION,
                    f"BBOT option {option} requires a value",
                    tool=Tool.BBOT,
                )
            multi[field_name].extend(values)
            continue
        if option in _BBOT_SINGLE_VALUE_OPTIONS:
            if eq:
                single[_BBOT_SINGLE_VALUE_OPTIONS[option]] = inline_value
                i += 1
                continue
            if i + 1 >= len(tokens) or tokens[i + 1].startswith("-"):
                raise PolicyViolationError(
                    ViolationCode.UNKNOWN_OPTION,
                    f"BBOT option {option} requires a value",
                    tool=Tool.BBOT,
                )
            single[_BBOT_SINGLE_VALUE_OPTIONS[option]] = tokens[i + 1]
            i += 2
            continue
        if arg in _BBOT_DEADLY_SWITCHES:
            allow_deadly = True
        elif arg == "--strict-scope":
            strict_scope = True
        elif arg == "--no-deps":
            no_deps = True
        elif arg in _BBOT_SAFE_SWITCHES:
            if arg not in {"-y", "--yes", "-s", "--silent"}:
                switches.append(arg)
        else:
            raise PolicyViolationError(
                ViolationCode.UNKNOWN_OPTION,
                f"BBOT option {arg!r} is not recognised by the policy gate",
                tool=Tool.BBOT,
                details={"option": arg},
            )
        i += 1

    config_pairs: list[tuple[str, str]] = []
    config_files: list[str] = []
    for item in multi["config"]:
        if "=" in item:
            key, _, val = item.partition("=")
            config_pairs.append((key.strip(), val.strip()))
        else:
            config_files.append(item)

    return BbotInvocation(
        targets=tuple(multi["targets"]),
        modules=tuple(_split_values(multi["modules"])),
        flags=tuple(_split_values(multi["flags"])),
        require_flags=tuple(_split_values(multi["require_flags"])) if require_flags_given else (),
        exclude_flags=tuple(_split_values(multi["exclude_flags"])),
        exclude_modules=tuple(_split_values(multi["exclude_modules"])),
        presets=tuple(_split_values(multi["presets"])),
        config=tuple(config_pairs),
        config_files=tuple(config_files),
        whitelist=tuple(multi["whitelist"]),
        blacklist=tuple(multi["blacklist"]),
        output_modules=tuple(_split_values(multi["output_modules"])),
        output_dir=single["output_dir"],
        scan_name=single["scan_name"],
        allow_deadly=allow_deadly,
        strict_scope=strict_scope,
        no_deps=no_deps,
        extra_switches=tuple(switches),
    )


# --------------------------------------------------------------------------- audit


class PolicyAuditEvent(BaseModel):
    """Row destined for the append-only ``audit_logs`` table."""

    model_config = ConfigDict(frozen=True)

    actor: str
    role: str
    action: str
    resource: str
    policy_enforced: bool = True
    details: dict[str, Any] = Field(default_factory=dict)


class AuditSink(Protocol):
    """Persists audit events. Implemented by ``db.audit.PostgresAuditSink``."""

    async def record(self, event: PolicyAuditEvent) -> None: ...


# --------------------------------------------------------------------------- decisions


@dataclass(frozen=True)
class PolicyDecision:
    """Outcome of an allowed check."""

    tool: Tool
    targets: tuple[str, ...]
    scopes: tuple[str, ...]
    passive_enforced: bool
    policy_hash: str
    argv: tuple[str, ...] = ()


@dataclass(frozen=True)
class _ResolvedTarget:
    target: ParsedTarget
    scope: ScopeRule


class PolicyGate:
    """Evaluates scanner invocations against a loaded TARGET_POLICY."""

    def __init__(self, loaded: LoadedPolicy, *, global_passive_only: bool) -> None:
        self._loaded = loaded
        self._global_passive_only = global_passive_only

    @classmethod
    def from_path(cls, path: Path, *, global_passive_only: bool) -> PolicyGate:
        return cls(load_target_policy(path), global_passive_only=global_passive_only)

    @property
    def policy(self) -> TargetPolicy:
        return self._loaded.policy

    @property
    def policy_hash(self) -> str:
        return self._loaded.policy_hash

    @property
    def global_passive_only(self) -> bool:
        return self._global_passive_only

    # -- scope resolution -------------------------------------------------------------------

    def resolve_scope(self, raw_target: str, *, tool: Tool) -> ScopeRule:
        """Return the most specific scope covering ``raw_target`` or raise OUT_OF_SCOPE."""
        return self._resolve(raw_target, tool=tool).scope

    def _resolve(self, raw_target: str, *, tool: Tool) -> _ResolvedTarget:
        try:
            target = parse_target(raw_target)
        except ValueError as exc:
            raise PolicyViolationError(
                ViolationCode.INVALID_TARGET, str(exc), tool=tool, targets=[raw_target]
            ) from exc

        matches: list[tuple[int, ScopeRule]] = []
        for scope in self.policy.scopes:
            if target.host is not None and scope.matches_host(target.host):
                specificity = max(
                    (
                        len(d)
                        for d in scope.domains
                        if target.host == d or target.host.endswith("." + d)
                    ),
                    default=0,
                )
                matches.append((specificity, scope))
            elif target.network is not None and scope.matches_network(target.network):
                specificity = max(
                    (
                        n.prefixlen
                        for n in scope.networks
                        if n.version == target.network.version and target.network.subnet_of(n)  # type: ignore[arg-type]
                    ),
                    default=0,
                )
                matches.append((specificity, scope))

        if not matches:
            raise PolicyViolationError(
                ViolationCode.OUT_OF_SCOPE,
                f"target {raw_target!r} is not covered by any TARGET_POLICY scope",
                tool=tool,
                targets=[raw_target],
            )
        # Most specific wins; on ties the stricter (passive-only) scope wins.
        matches.sort(key=lambda m: (m[0], m[1].passive_only), reverse=True)
        return _ResolvedTarget(target=target, scope=matches[0][1])

    def _resolve_all(self, targets: Sequence[str], *, tool: Tool) -> list[_ResolvedTarget]:
        if not targets:
            raise PolicyViolationError(
                ViolationCode.INVALID_TARGET, f"{tool} invocation has no targets", tool=tool
            )
        resolved = [self._resolve(t, tool=tool) for t in targets]
        for item in resolved:
            if tool not in item.scope.allowed_tools:
                raise PolicyViolationError(
                    ViolationCode.TOOL_NOT_ALLOWED,
                    f"{tool} is not an allowed tool for scope {item.scope.name!r}",
                    tool=tool,
                    targets=[item.target.raw],
                    details={"scope": item.scope.name},
                )
        return resolved

    def is_passive_enforced(self, scope: ScopeRule) -> bool:
        return self._global_passive_only or scope.passive_only

    # -- BBOT ----------------------------------------------------------------------------------

    def check_bbot(self, invocation: BbotInvocation) -> PolicyDecision:
        """Validate a BBOT invocation; raise :class:`PolicyViolationError` on any breach."""
        resolved = self._resolve_all(invocation.targets, tool=Tool.BBOT)
        # Whitelist entries widen what BBOT treats as in-scope, so they must be in policy too.
        for entry in invocation.whitelist:
            self._resolve(entry, tool=Tool.BBOT)

        passive = any(self.is_passive_enforced(r.scope) for r in resolved)
        if invocation.allow_deadly and (passive or self._global_passive_only):
            raise self._bbot_violation(
                ViolationCode.DEADLY_MODULES,
                "--allow-deadly is forbidden on passive-only targets",
                invocation,
            )
        if passive:
            self._check_bbot_passive_rules(invocation)

        return PolicyDecision(
            tool=Tool.BBOT,
            targets=invocation.targets,
            scopes=tuple(sorted({r.scope.name for r in resolved})),
            passive_enforced=passive,
            policy_hash=self.policy_hash,
            argv=tuple(invocation.to_argv()),
        )

    def check_bbot_argv(self, argv: Sequence[str]) -> PolicyDecision:
        """Parse and validate a raw BBOT argv."""
        return self.check_bbot(parse_bbot_argv(argv))

    def _check_bbot_passive_rules(self, inv: BbotInvocation) -> None:
        rules = self.policy.bbot
        missing = rules.required_flags - set(inv.require_flags)
        if missing:
            raise self._bbot_violation(
                ViolationCode.MISSING_REQUIRED_FLAG,
                f"passive-only targets require -rf {' '.join(sorted(missing))}",
                inv,
                missing=sorted(missing),
            )
        for flag in inv.flags:
            if flag in rules.denied_flags or flag not in rules.allowed_flags:
                raise self._bbot_violation(
                    ViolationCode.ACTIVE_FLAG,
                    f"BBOT flag {flag!r} is not permitted on passive-only targets",
                    inv,
                    flag=flag,
                )
        for preset in inv.presets:
            if preset in rules.denied_presets or preset not in rules.allowed_presets:
                raise self._bbot_violation(
                    ViolationCode.PRESET_NOT_ALLOWED,
                    f"BBOT preset {preset!r} is not permitted on passive-only targets",
                    inv,
                    preset=preset,
                )
        for module in inv.modules:
            if module in rules.denied_modules or module not in rules.passive_module_allowlist:
                raise self._bbot_violation(
                    ViolationCode.ACTIVE_MODULE,
                    f"BBOT module {module!r} is not an allow-listed passive module",
                    inv,
                    module=module,
                )
        if inv.config_files:
            raise self._bbot_violation(
                ViolationCode.CONFIG_NOT_ALLOWED,
                "BBOT config files cannot be verified by the gate; pass key=value overrides",
                inv,
                config_files=list(inv.config_files),
            )
        for key, _value in inv.config:
            lowered = key.lower()
            if any(
                lowered == p or lowered.startswith(p + ".") or lowered.startswith(p + "_")
                for p in rules.denied_config_prefixes
            ):
                raise self._bbot_violation(
                    ViolationCode.CONFIG_NOT_ALLOWED,
                    f"BBOT config override {key!r} is not permitted on passive-only targets",
                    inv,
                    config_key=key,
                )

    @staticmethod
    def _bbot_violation(
        code: ViolationCode, message: str, inv: BbotInvocation, **details: Any
    ) -> PolicyViolationError:
        return PolicyViolationError(
            code, message, tool=Tool.BBOT, targets=inv.targets, details=details
        )

    # -- URLScan.io --------------------------------------------------------------------------

    def check_urlscan(
        self, targets: Sequence[str], *, operation: UrlscanOperation
    ) -> PolicyDecision:
        resolved = self._resolve_all(targets, tool=Tool.URLSCAN)
        passive = any(self.is_passive_enforced(r.scope) for r in resolved)
        if passive and operation is UrlscanOperation.SUBMIT:
            raise PolicyViolationError(
                ViolationCode.PASSIVE_ONLY_TARGET,
                "URLScan.io submissions trigger an active crawl; only search is permitted",
                tool=Tool.URLSCAN,
                targets=targets,
                details={"operation": operation.value},
            )
        return PolicyDecision(
            tool=Tool.URLSCAN,
            targets=tuple(targets),
            scopes=tuple(sorted({r.scope.name for r in resolved})),
            passive_enforced=passive,
            policy_hash=self.policy_hash,
        )

    # -- Nuclei --------------------------------------------------------------------------------

    def check_nuclei(self, targets: Sequence[str], *, at: datetime | None = None) -> PolicyDecision:
        return self._check_active(Tool.NUCLEI, targets, at=at)

    # -- lab HTTP fetch ------------------------------------------------------------------------

    def check_http_fetch(
        self, targets: Sequence[str], *, at: datetime | None = None
    ) -> PolicyDecision:
        """praman requesting a URL itself. Targets may be hostnames or full URLs."""
        return self._check_active(Tool.HTTP_FETCH, targets, at=at)

    def check_intel_feed(
        self, url: str, *, allowed_hosts: Iterable[str], method: str = "GET"
    ) -> PolicyDecision:
        """Allow read-only HTTPS requests only to explicitly configured feed hosts."""
        parsed = urlsplit(url)
        host = (parsed.hostname or "").lower().rstrip(".")
        allowed = {value.strip().lower().rstrip(".") for value in allowed_hosts if value.strip()}
        safe_resource = f"{host}{parsed.path}"
        try:
            port = parsed.port
        except ValueError:
            port = -1
        reason = None
        if (
            parsed.scheme != "https"
            or not host
            or parsed.username is not None
            or parsed.password is not None
            or port not in (None, 443)
        ):
            reason = "intelligence sources require credential-free HTTPS on the standard port"
        elif host == "au.bank.in" or host.endswith(".au.bank.in"):
            reason = "direct requests to the passive-only bank scope are forbidden"
        elif host not in allowed:
            reason = f"intelligence source host {host!r} is not allow-listed"
        elif method.upper() not in {"GET", "POST"}:
            reason = "intelligence feed method is not read-only"
        if reason is not None:
            raise PolicyViolationError(
                ViolationCode.INTEL_SOURCE_NOT_ALLOWED,
                reason,
                tool=Tool.INTEL_FEED,
                targets=(safe_resource,),
            )
        return PolicyDecision(
            tool=Tool.INTEL_FEED,
            targets=(safe_resource,),
            scopes=(),
            passive_enforced=True,
            policy_hash=self.policy_hash,
        )

    def check_webhook(
        self, url: str, *, allowed_hosts: Iterable[str], lab_hosts: Iterable[str] = ()
    ) -> PolicyDecision:
        """Allow a POST only to a configured SIEM/Jira/ServiceNow host.

        HTTPS on the standard port is required, except for the named Mode A simulation sink
        which is reachable only over the internal lab network. The bank domain is never a
        webhook target and URLs may not carry credentials.
        """
        parsed = urlsplit(url)
        host = (parsed.hostname or "").lower().rstrip(".")
        allowed = {value.strip().lower().rstrip(".") for value in allowed_hosts if value.strip()}
        lab = {value.strip().lower().rstrip(".") for value in lab_hosts if value.strip()}
        try:
            port = parsed.port
        except ValueError:
            port = -1
        https_ok = parsed.scheme == "https" and port in (None, 443)
        lab_ok = parsed.scheme == "http" and host in lab
        reason = None
        if not host or parsed.username is not None or parsed.password is not None:
            reason = "webhook URL must be absolute and credential-free"
        elif not (https_ok or lab_ok):
            reason = "webhooks require HTTPS (plain HTTP is allowed only to the lab sink)"
        elif host == "au.bank.in" or host.endswith(".au.bank.in"):
            reason = "the passive-only bank scope is never a webhook target"
        elif host not in allowed:
            reason = f"webhook host {host!r} is not configured"
        if reason is not None:
            raise PolicyViolationError(
                ViolationCode.WEBHOOK_NOT_ALLOWED,
                reason,
                tool=Tool.WEBHOOK,
                targets=(f"{host}{parsed.path}",),
            )
        return PolicyDecision(
            tool=Tool.WEBHOOK,
            targets=(f"{host}{parsed.path}",),
            scopes=(),
            passive_enforced=True,
            policy_hash=self.policy_hash,
        )

    def _check_active(
        self, tool: Tool, targets: Sequence[str], *, at: datetime | None
    ) -> PolicyDecision:
        moment = at or datetime.now(UTC)
        if moment.tzinfo is None:
            raise ValueError(f"{tool.value} checks require a timezone-aware timestamp")
        if self._global_passive_only:
            raise PolicyViolationError(
                ViolationCode.GLOBAL_PASSIVE_ONLY,
                f"PASSIVE_ONLY=true: {tool.value} is disabled for every target",
                tool=tool,
                targets=targets,
            )
        # Passive-only targets are rejected before the tool allow-list so the reason is explicit.
        resolved = [self._resolve(t, tool=tool) for t in targets] if targets else []
        if not resolved:
            raise PolicyViolationError(
                ViolationCode.INVALID_TARGET, f"{tool.value} invocation has no targets", tool=tool
            )
        for item in resolved:
            if item.scope.passive_only:
                raise PolicyViolationError(
                    ViolationCode.PASSIVE_ONLY_TARGET,
                    f"{tool.value} is forbidden on passive-only scope {item.scope.name!r}",
                    tool=tool,
                    targets=[item.target.raw],
                    details={"scope": item.scope.name},
                )
        self._resolve_all(targets, tool=tool)
        for item in resolved:
            if not item.scope.is_authorized_at(moment):
                raise PolicyViolationError(
                    ViolationCode.OUTSIDE_AUTHORIZED_WINDOW,
                    f"no authorized window for scope {item.scope.name!r} at {moment.isoformat()}",
                    tool=tool,
                    targets=[item.target.raw],
                    details={"scope": item.scope.name, "at": moment.isoformat()},
                )
        return PolicyDecision(
            tool=tool,
            targets=tuple(targets),
            scopes=tuple(sorted({r.scope.name for r in resolved})),
            passive_enforced=False,
            policy_hash=self.policy_hash,
        )

    # -- audited enforcement -------------------------------------------------------------------

    async def enforce_bbot(
        self, invocation: BbotInvocation, *, actor: str, role: str, audit: AuditSink
    ) -> PolicyDecision:
        """Check a BBOT invocation and record the decision in the audit ledger."""
        return await self._audited(
            Tool.BBOT, invocation.targets, actor, role, audit, lambda: self.check_bbot(invocation)
        )

    async def enforce_urlscan(
        self,
        targets: Sequence[str],
        *,
        operation: UrlscanOperation,
        actor: str,
        role: str,
        audit: AuditSink,
    ) -> PolicyDecision:
        return await self._audited(
            Tool.URLSCAN,
            targets,
            actor,
            role,
            audit,
            lambda: self.check_urlscan(targets, operation=operation),
            extra={"operation": operation.value},
        )

    async def enforce_nuclei(
        self,
        targets: Sequence[str],
        *,
        actor: str,
        role: str,
        audit: AuditSink,
        at: datetime | None = None,
    ) -> PolicyDecision:
        return await self._audited(
            Tool.NUCLEI, targets, actor, role, audit, lambda: self.check_nuclei(targets, at=at)
        )

    async def enforce_http_fetch(
        self,
        targets: Sequence[str],
        *,
        actor: str,
        role: str,
        audit: AuditSink,
        at: datetime | None = None,
    ) -> PolicyDecision:
        return await self._audited(
            Tool.HTTP_FETCH,
            targets,
            actor,
            role,
            audit,
            lambda: self.check_http_fetch(targets, at=at),
        )

    async def enforce_intel_feed(
        self,
        url: str,
        *,
        allowed_hosts: Iterable[str],
        actor: str,
        role: str,
        audit: AuditSink,
        method: str = "GET",
    ) -> PolicyDecision:
        parsed = urlsplit(url)
        resource = f"{parsed.hostname or '<invalid>'}{parsed.path}"
        try:
            decision = self.check_intel_feed(url, allowed_hosts=allowed_hosts, method=method)
        except PolicyViolationError as exc:
            await audit.record(
                PolicyAuditEvent(
                    actor=actor,
                    role=role,
                    action="policy.intel_feed.deny",
                    resource=resource,
                    details={
                        "tool": Tool.INTEL_FEED.value,
                        "policy_hash": self.policy_hash,
                        "violation": exc.code.value,
                        "reason": exc.message,
                        "method": method.upper(),
                    },
                )
            )
            raise
        await audit.record(
            PolicyAuditEvent(
                actor=actor,
                role=role,
                action="policy.intel_feed.allow",
                resource=resource,
                details={
                    "tool": Tool.INTEL_FEED.value,
                    "policy_hash": self.policy_hash,
                    "passive_enforced": True,
                    "method": method.upper(),
                },
            )
        )
        return decision

    async def enforce_webhook(
        self,
        url: str,
        *,
        allowed_hosts: Iterable[str],
        lab_hosts: Iterable[str] = (),
        actor: str,
        role: str,
        audit: AuditSink,
    ) -> PolicyDecision:
        parsed = urlsplit(url)
        resource = f"{parsed.hostname or '<invalid>'}{parsed.path}"
        try:
            decision = self.check_webhook(url, allowed_hosts=allowed_hosts, lab_hosts=lab_hosts)
        except PolicyViolationError as exc:
            await audit.record(
                PolicyAuditEvent(
                    actor=actor,
                    role=role,
                    action="policy.webhook.deny",
                    resource=resource,
                    details={
                        "tool": Tool.WEBHOOK.value,
                        "policy_hash": self.policy_hash,
                        "violation": exc.code.value,
                        "reason": exc.message,
                    },
                )
            )
            raise
        await audit.record(
            PolicyAuditEvent(
                actor=actor,
                role=role,
                action="policy.webhook.allow",
                resource=resource,
                details={"tool": Tool.WEBHOOK.value, "policy_hash": self.policy_hash},
            )
        )
        return decision

    async def _audited(
        self,
        tool: Tool,
        targets: Sequence[str],
        actor: str,
        role: str,
        audit: AuditSink,
        check: Callable[[], PolicyDecision],
        extra: dict[str, Any] | None = None,
    ) -> PolicyDecision:
        resource = ",".join(targets) if targets else "<none>"
        base = {"tool": tool.value, "policy_hash": self.policy_hash, **(extra or {})}
        try:
            decision = check()
        except PolicyViolationError as exc:
            await audit.record(
                PolicyAuditEvent(
                    actor=actor,
                    role=role,
                    action=f"policy.{tool.value}.deny",
                    resource=resource,
                    details={
                        **base,
                        "violation": exc.code.value,
                        "reason": exc.message,
                        **exc.details,
                    },
                )
            )
            raise
        await audit.record(
            PolicyAuditEvent(
                actor=actor,
                role=role,
                action=f"policy.{tool.value}.allow",
                resource=resource,
                details={
                    **base,
                    "scopes": list(decision.scopes),
                    "passive_enforced": decision.passive_enforced,
                },
            )
        )
        return decision

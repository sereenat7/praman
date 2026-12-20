"""Features and Snorkel labeling functions for environment classification (PRD T2.1).

Features are built from Phase 3 outputs only (DNS/TLS observations, third-party
or lab captures, CMDB, WAF/eBPF traffic, runtime inventory). Each labeling
function votes for one environment or abstains; Snorkel's ``LabelModel`` learns
their accuracies and correlations from the agreement pattern (tier 1).

All token lists and thresholds are **[JUDGEMENT]**, calibrated with the
evaluation harness (docs/Evaluation.md).
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field

from adapters.base import AssetRecord, TrafficEvent
from intel.models import CapturedResponse, HostObservation
from vuln.models import CLASSIFIABLE, EnvironmentLabel

ABSTAIN = -1
LABELS: tuple[EnvironmentLabel, ...] = CLASSIFIABLE
INDEX: dict[EnvironmentLabel, int] = {label: i for i, label in enumerate(LABELS)}

_TOKEN_SPLIT = re.compile(r"[^a-z0-9]+")
_TITLE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)

# Hostname / title tokens per environment [JUDGEMENT]
TOKENS: dict[EnvironmentLabel, frozenset[str]] = {
    EnvironmentLabel.DEV: frozenset({"dev", "develop", "development", "devel", "dv"}),
    EnvironmentLabel.UAT: frozenset({"uat", "staging", "stage", "stg", "preprod", "pre", "pprd"}),
    EnvironmentLabel.QA: frozenset({"qa", "qas", "quality"}),
    EnvironmentLabel.TEST: frozenset({"test", "tst", "testing", "sit"}),
    EnvironmentLabel.SANDBOX: frozenset({"sandbox", "sbx", "demo", "playground", "lab"}),
    EnvironmentLabel.PROD: frozenset({"prod", "prd", "production", "live", "www"}),
}
_NON_PROD = frozenset().union(*(v for k, v in TOKENS.items() if k is not EnvironmentLabel.PROD))
_ENV_HEADERS = ("x-environment", "x-env", "x-app-env", "x-deployment-environment")


@dataclass(frozen=True)
class AssetFeatures:
    fqdn: str
    host_tokens: frozenset[str]
    cmdb_environment: str | None = None
    internet_facing: bool = False
    has_http: bool = False
    has_banner: bool = False
    has_runtime: bool = False
    edge_protected: bool = False
    """A CDN or WAF fronts the host (from captures' headers or the infra profile)."""
    tls_issuers: tuple[str, ...] = ()
    cert_sans: tuple[str, ...] = ()
    page_titles: tuple[str, ...] = ()
    env_headers: tuple[str, ...] = ()
    requests: int = 0
    authenticated_ratio: float = 0.0
    sources: tuple[str, ...] = field(default_factory=tuple)

    @property
    def sparse(self) -> bool:
        """DNS-only evidence: no HTTP, banner, inventory, runtime or traffic (PRD edge case 1)."""
        return not (
            self.has_http
            or self.has_banner
            or self.has_runtime
            or self.cmdb_environment
            or self.requests
        )

    def text(self) -> str:
        """Plain-text rendering for GLiClass / SetFit / the LLM (no internal identifiers)."""
        parts = [
            f"hostname: {self.fqdn}",
            f"hostname tokens: {' '.join(sorted(self.host_tokens))}",
            f"internet facing: {'yes' if self.internet_facing else 'no'}",
            f"behind CDN or WAF: {'yes' if self.edge_protected else 'no'}",
            f"responds to HTTP: {'yes' if self.has_http else 'no'}",
            f"observed requests: {self.requests}",
            f"share of authenticated requests: {self.authenticated_ratio:.2f}",
        ]
        if self.tls_issuers:
            parts.append(f"TLS issuers: {', '.join(self.tls_issuers[:3])}")
        if self.page_titles:
            parts.append(f"page titles: {' | '.join(self.page_titles[:3])}")
        if self.env_headers:
            parts.append(f"environment headers: {', '.join(self.env_headers[:3])}")
        return "\n".join(parts)


def _tokens(value: str) -> frozenset[str]:
    return frozenset(t for t in _TOKEN_SPLIT.split(value.lower()) if t)


def build_features(
    fqdns: Sequence[str],
    *,
    hosts: Sequence[HostObservation],
    captures: Sequence[CapturedResponse],
    cmdb: Sequence[AssetRecord],
    traffic: Sequence[TrafficEvent],
    runtime_hosts: frozenset[str],
    edge: Mapping[str, bool],
) -> list[AssetFeatures]:
    by_host = {h.fqdn: h for h in hosts}
    by_cmdb = {a.fqdn: a for a in cmdb}
    caps: dict[str, list[CapturedResponse]] = {}
    for capture in captures:
        caps.setdefault(capture.fqdn, []).append(capture)
    hits: dict[str, list[TrafficEvent]] = {}
    for event in traffic:
        hits.setdefault(event.host, []).append(event)
    out: list[AssetFeatures] = []
    for fqdn in sorted(set(fqdns)):
        host = by_host.get(fqdn)
        record = by_cmdb.get(fqdn)
        host_caps = caps.get(fqdn, [])
        events = hits.get(fqdn, [])
        titles = tuple(
            m.group(1).strip()[:120] for c in host_caps if (m := _TITLE.search(c.body or ""))
        )
        env_headers = tuple(
            f"{h}={c.headers[h]}" for c in host_caps for h in _ENV_HEADERS if h in c.headers
        )
        authed = [e for e in events if e.auth_present]
        certs = host.certificates if host else ()
        out.append(
            AssetFeatures(
                fqdn=fqdn,
                host_tokens=_tokens(fqdn),
                cmdb_environment=(
                    record.environment.value if record and record.environment else None
                ),
                internet_facing=bool(record.internet_facing) if record else bool(host_caps),
                has_http=any(c.status is not None for c in host_caps),
                has_banner=bool(host and any(p.banner for p in host.ports)),
                has_runtime=fqdn in runtime_hosts,
                edge_protected=edge.get(fqdn, False),
                tls_issuers=tuple(sorted({c.issuer for c in certs if c.issuer})),
                cert_sans=tuple(sorted({s for c in certs for s in c.sans})),
                page_titles=titles,
                env_headers=env_headers,
                requests=len(events),
                authenticated_ratio=(len(authed) / len(events)) if events else 0.0,
                sources=tuple(sorted(host.sources)) if host else (),
            )
        )
    return out


# --------------------------------------------------------------------------- labeling functions

LabelingFunction = Callable[[AssetFeatures], int]


def _vote(label: EnvironmentLabel) -> int:
    return INDEX[label]


def lf_cmdb_environment(f: AssetFeatures) -> int:
    if f.cmdb_environment is None:
        return ABSTAIN
    try:
        return _vote(EnvironmentLabel(f.cmdb_environment))
    except ValueError:
        return ABSTAIN


def lf_hostname_token(f: AssetFeatures) -> int:
    hits = [label for label, tokens in TOKENS.items() if f.host_tokens & tokens]
    # Ambiguous names (e.g. "prod-test") abstain rather than guess.
    return _vote(hits[0]) if len(hits) == 1 else ABSTAIN


def lf_title_token(f: AssetFeatures) -> int:
    tokens: frozenset[str] = frozenset()
    if f.page_titles:
        tokens = frozenset().union(*(_tokens(t) for t in f.page_titles))
    hits = [
        label for label, words in TOKENS.items()
        if label is not EnvironmentLabel.PROD and tokens & words
    ]  # fmt: skip
    return _vote(hits[0]) if len(hits) == 1 else ABSTAIN


def lf_environment_header(f: AssetFeatures) -> int:
    for header in f.env_headers:
        value = header.split("=", 1)[1]
        hits = [label for label, words in TOKENS.items() if _tokens(value) & words]
        if len(hits) == 1:
            return _vote(hits[0])
    return ABSTAIN


def lf_public_edge_protected(f: AssetFeatures) -> int:
    """Internet-facing behind a CDN/WAF with no non-prod token: banks front Prod this way."""
    if f.internet_facing and f.edge_protected and not (f.host_tokens & _NON_PROD):
        return _vote(EnvironmentLabel.PROD)
    return ABSTAIN


def lf_authenticated_traffic(f: AssetFeatures) -> int:
    """Sustained, mostly authenticated customer traffic indicates Prod [JUDGEMENT: 100 / 0.5]."""
    if f.requests >= 100 and f.authenticated_ratio >= 0.5 and not (f.host_tokens & _NON_PROD):
        return _vote(EnvironmentLabel.PROD)
    return ABSTAIN


def lf_staging_certificate(f: AssetFeatures) -> int:
    """Let's Encrypt staging / fake issuers are only used for testing."""
    if any("staging" in i.lower() or "fake le" in i.lower() for i in f.tls_issuers):
        return _vote(EnvironmentLabel.TEST)
    return ABSTAIN


def lf_san_tokens(f: AssetFeatures) -> int:
    """Every certificate SAN carries the same non-prod token."""
    if not f.cert_sans:
        return ABSTAIN
    per_san = [
        {label for label, words in TOKENS.items() if _tokens(s) & words} for s in f.cert_sans
    ]
    common = set.intersection(*per_san) if per_san else set()
    common.discard(EnvironmentLabel.PROD)
    return _vote(next(iter(common))) if len(common) == 1 else ABSTAIN


LABELING_FUNCTIONS: tuple[LabelingFunction, ...] = (
    lf_cmdb_environment,
    lf_hostname_token,
    lf_title_token,
    lf_environment_header,
    lf_public_edge_protected,
    lf_authenticated_traffic,
    lf_staging_certificate,
    lf_san_tokens,
)


def label_matrix(features: Sequence[AssetFeatures]) -> list[list[int]]:
    return [[lf(f) for lf in LABELING_FUNCTIONS] for f in features]

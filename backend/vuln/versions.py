"""Version ordering per ecosystem and OSV range evaluation.

* ``PyPI``: PEP 440 via :mod:`packaging` [STANDARD].
* ``npm``, ``crates.io``, ``Go``, ``SEMVER`` ranges: Semantic Versioning 2.0.0
  precedence (Go's leading ``v`` stripped) [STANDARD].
* Everything else (Maven, NuGet, RubyGems, ...): a Maven-``ComparableVersion``
  style ordering over numeric and qualifier tokens. Results from this ordering
  carry ``exact=False`` so callers can flag them ``version_range_approx``.

OSV range evaluation follows the OSV schema's "evaluation" algorithm:
https://ossf.github.io/osv-schema/#evaluation
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from functools import cmp_to_key
from typing import Any

from packaging.version import InvalidVersion, Version

from vuln.purl import normalise_name


class VersionError(ValueError):
    """A version string cannot be ordered in its ecosystem."""


EXACT_ECOSYSTEMS = frozenset({"PyPI", "npm", "crates.io", "Go"})

_SEMVER = re.compile(
    r"^v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)


def _semver_key(value: str) -> tuple[int, int, int, tuple[tuple[int, int | str], ...], int]:
    match = _SEMVER.match(value.strip())
    if not match:
        raise VersionError(f"not a semantic version: {value!r}")
    major, minor, patch, pre = match.groups()
    if pre is None:
        # A release ranks above every pre-release of the same core version.
        return int(major), int(minor), int(patch), (), 1
    ids: list[tuple[int, int | str]] = []
    for ident in pre.split("."):
        # Numeric identifiers rank below alphanumeric ones (SemVer §11.4.3).
        ids.append((0, int(ident)) if ident.isdigit() else (1, ident))
    return int(major), int(minor), int(patch), tuple(ids), 0


def _ident_lt(x: tuple[int, int | str], y: tuple[int, int | str]) -> bool:
    if x[0] != y[0]:
        return x[0] < y[0]
    return str(x[1]) < str(y[1]) if x[0] == 1 else int(x[1]) < int(y[1])


def _semver_cmp(a: str, b: str) -> int:
    ka, kb = _semver_key(a), _semver_key(b)
    core_a, core_b = ka[:3], kb[:3]
    if core_a != core_b:
        return -1 if core_a < core_b else 1
    if ka[4] != kb[4]:
        return -1 if ka[4] < kb[4] else 1
    pa, pb = ka[3], kb[3]
    for x, y in zip(pa, pb, strict=False):
        if x != y:
            return -1 if _ident_lt(x, y) else 1
    return (len(pa) > len(pb)) - (len(pa) < len(pb))


_QUALIFIERS = {
    "alpha": 1,
    "a": 1,
    "beta": 2,
    "b": 2,
    "milestone": 3,
    "m": 3,
    "rc": 4,
    "cr": 4,
    "snapshot": 5,
    "": 6,
    "ga": 6,
    "final": 6,
    "release": 6,
    "sp": 7,
}
_TOKEN = re.compile(r"\d+|[A-Za-z]+")


def _generic_key(value: str) -> tuple[tuple[int, int, str], ...]:
    tokens = _TOKEN.findall(value.lower())
    if not tokens:
        raise VersionError(f"no version tokens in {value!r}")
    key: list[tuple[int, int, str]] = []
    for token in tokens:
        if token.isdigit():
            key.append((2, int(token), ""))
        else:
            # Known qualifiers order as Maven does; unknown ones after "release".
            key.append((1, _QUALIFIERS.get(token, 8), token))
    # Trailing zeros and release qualifiers do not change the version (1.0 == 1.0.0 == 1.0-ga).
    while key and key[-1] in {(2, 0, ""), (1, 6, "ga"), (1, 6, "final"), (1, 6, "release")}:
        key.pop()
    return tuple(key)


def _generic_cmp(a: str, b: str) -> int:
    ka, kb = _generic_key(a), _generic_key(b)
    for x, y in zip(ka, kb, strict=False):
        if x != y:
            return -1 if x < y else 1
    if len(ka) == len(kb):
        return 0
    longer, sign = (ka, 1) if len(ka) > len(kb) else (kb, -1)
    nxt = longer[min(len(ka), len(kb))]
    # 1.0.1 > 1.0 but 1.0-alpha < 1.0
    return sign if nxt[0] == 2 or nxt[1] > 6 else -sign


def compare(ecosystem: str | None, a: str, b: str) -> int:
    """-1, 0 or 1. Raises :class:`VersionError` when a version cannot be parsed."""
    if ecosystem == "PyPI":
        try:
            va, vb = Version(a), Version(b)
        except InvalidVersion as exc:
            raise VersionError(str(exc)) from exc
        return (va > vb) - (va < vb)
    if ecosystem in {"npm", "crates.io", "Go", "SEMVER"}:
        return _semver_cmp(a, b)
    return _generic_cmp(a, b)


def is_exact(ecosystem: str | None) -> bool:
    return ecosystem in EXACT_ECOSYSTEMS


def sort_versions(ecosystem: str | None, versions: Sequence[str]) -> list[str]:
    def cmp(x: str, y: str) -> int:
        return compare(ecosystem, x, y)

    return sorted(versions, key=cmp_to_key(cmp))


@dataclass(frozen=True)
class RangeMatch:
    affected: bool
    exact: bool
    reason: str
    """``listed_version``, ``range``, ``all_versions`` or ``not_affected``."""


def osv_affects(affected: Mapping[str, Any], ecosystem: str, version: str | None) -> RangeMatch:
    """Does one OSV ``affected[]`` entry cover ``version`` of the package?

    ``version=None`` (unknown installed version) matches only entries that cover
    every version.
    """
    listed = [str(v) for v in affected.get("versions") or []]
    if version is not None and version in listed:
        return RangeMatch(True, True, "listed_version")
    for rng in affected.get("ranges") or []:
        rtype = str(rng.get("type", ""))
        if rtype not in {"SEMVER", "ECOSYSTEM"}:
            continue  # GIT ranges need commit history; never matched by version
        events: list[Mapping[str, Any]] = list(rng.get("events") or [])
        if _covers_all(events):
            return RangeMatch(True, True, "all_versions")
        if version is None:
            continue
        eco = "SEMVER" if rtype == "SEMVER" else ecosystem
        try:
            if _in_range(eco, version, events):
                return RangeMatch(True, is_exact(eco) or eco == "SEMVER", "range")
        except VersionError:
            continue
    return RangeMatch(False, True, "not_affected")


_EVENT_KINDS = ("introduced", "fixed", "last_affected", "limit")


def _covers_all(events: Sequence[Mapping[str, Any]]) -> bool:
    introduced_zero = any(str(e.get("introduced")) == "0" for e in events)
    limited = any(k in e for e in events for k in ("fixed", "last_affected", "limit"))
    return introduced_zero and not limited


def _in_range(ecosystem: str, version: str, events: Sequence[Mapping[str, Any]]) -> bool:
    def value(event: Mapping[str, Any]) -> str:
        return next(str(v) for k, v in event.items() if k in _EVENT_KINDS)

    def by_version(x: Mapping[str, Any], y: Mapping[str, Any]) -> int:
        vx, vy = value(x), value(y)
        if vx == vy:
            return 0
        if vx == "0":
            return -1
        if vy == "0":
            return 1
        return compare(ecosystem, vx, vy)

    ordered = sorted(
        (e for e in events if any(k in e for k in _EVENT_KINDS)), key=cmp_to_key(by_version)
    )
    affected = False
    for event in ordered:
        if "introduced" in event:
            intro = str(event["introduced"])
            if intro == "0" or compare(ecosystem, version, intro) >= 0:
                affected = True
        elif "fixed" in event:
            if compare(ecosystem, version, str(event["fixed"])) >= 0:
                affected = False
        elif "last_affected" in event:
            if compare(ecosystem, version, str(event["last_affected"])) > 0:
                affected = False
        elif "limit" in event and compare(ecosystem, version, str(event["limit"])) >= 0:
            affected = False
    return affected


def same_package(ecosystem: str, a: str, b: str) -> bool:
    return normalise_name(ecosystem, a) == normalise_name(ecosystem, b)

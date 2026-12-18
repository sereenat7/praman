"""Fixed-version remediation guidance (Workstream F, data half).

The recommended version is the **smallest fixed version above the installed one**,
preferring one in the same major line (least disruptive upgrade). Sources: Trivy
``FixedVersion`` and Dependency-Track patched versions.

* OS packages (``Red Hat``, ``Debian``, ``Alpine``): the distro advisory's fixed
  build reported by Trivy is used as-is; distro version strings are not compared here.
* Ecosystems without exact ordering, or unparsable versions: the first fixed
  version in source-precedence order is returned unchanged.

Compensating controls come from the Private-VPC LLM (``ml.remediation``).
"""

from __future__ import annotations

import re
from collections.abc import Sequence

from vuln.models import Component, Observation, Source
from vuln.versions import VersionError, compare, sort_versions

_OS_ECOSYSTEMS = frozenset({"Red Hat", "Debian", "Alpine"})
_MAJOR = re.compile(r"\d+")


def _major(version: str) -> str | None:
    match = _MAJOR.search(version)
    return match.group(0) if match else None


def recommend(component: Component | None, observations: Sequence[Observation]) -> str | None:
    """``observations`` must already be in dedup rank order (primary first)."""
    fixed_in_order: list[str] = []
    for obs in observations:
        for version in obs.fixed_versions:
            if version not in fixed_in_order:
                fixed_in_order.append(version)
    if not fixed_in_order:
        return None
    ecosystem = component.ecosystem if component else None
    if ecosystem in _OS_ECOSYSTEMS:
        trivy = [v for o in observations if o.source is Source.TRIVY for v in o.fixed_versions]
        return (trivy or fixed_in_order)[0]
    installed = component.version if component else None
    try:
        ordered = sort_versions(ecosystem, fixed_in_order)
        above = (
            [v for v in ordered if compare(ecosystem, v, installed) > 0] if installed else ordered
        )
    except VersionError:
        return fixed_in_order[0]
    if not above:
        return None
    major = _major(installed) if installed else None
    same_line = [v for v in above if major is not None and _major(v) == major]
    return (same_line or above)[0]

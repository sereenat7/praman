"""Nuclei on the lab scope only (``labbank.local`` / authorized windows).

The activity calls ``PolicyGate.enforce_nuclei`` for the exact target list before
building this argv; the gate refuses every passive-only scope (``au.bank.in``)
and every target while ``PASSIVE_ONLY=true``. Output is JSON Lines (``-jsonl``):
``template-id``, ``info.{name,severity,classification.cve-id}``, ``host``,
``matched-at``, ``timestamp``.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any
from urllib.parse import urlsplit

from intel.models import Evidence
from vuln import confidence
from vuln.models import FindingKind, Observation, Source

NUCLEI = "nuclei"


def argv(targets: Sequence[str], *, templates: Sequence[str], rate_limit: int = 20) -> list[str]:
    if not targets:
        raise ValueError("nuclei needs at least one target")
    out = [
        NUCLEI,
        "-jsonl",
        "-silent",
        "-disable-update-check",
        "-no-interactsh",
        "-rate-limit",
        str(rate_limit),
    ]
    for template in templates:
        if template.startswith("-"):
            raise ValueError(f"refusing template argument {template!r}")
        out += ["-t", template]
    for target in targets:
        if target.startswith("-"):
            raise ValueError(f"refusing target argument {target!r}")
        out += ["-u", target]
    return out


def parse(rows: Sequence[Mapping[str, Any]]) -> list[Observation]:
    out: list[Observation] = []
    for row in rows:
        template = str(row.get("template-id") or "")
        info = row.get("info") or {}
        matched = str(row.get("matched-at") or row.get("host") or "")
        host = urlsplit(matched).hostname or str(row.get("host") or "")
        if not template or not host:
            continue
        cves = [str(c).upper() for c in (info.get("classification") or {}).get("cve-id") or []]
        kind = FindingKind.CVE if cves else FindingKind.MISCONFIG
        out.append(
            Observation(
                kind=kind,
                asset_fqdn=host,
                identifier=cves[0] if cves else f"nuclei:{template}",
                title=str(info.get("name") or template),
                source=Source.NUCLEI,
                confidence=confidence.NUCLEI_MATCH,
                severity=str(info.get("severity") or "").upper() or None,
                aliases=tuple(cves[1:]),
                evidence=(
                    Evidence(
                        source=f"nuclei:{template}",
                        kind="template_match",
                        value=f"{template} matched {matched}",
                        reference=matched,
                    ),
                ),
                details={"template": template, "lab_only": True},
            )
        )
    return out

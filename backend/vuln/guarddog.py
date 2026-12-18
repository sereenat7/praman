"""DataDog GuardDog: optional heuristic malicious-package scanner (Workstream C).

``guarddog <ecosystem> scan <package> --version <v> --output-format json`` downloads
the published package from its public registry (never from a bank host) and runs
YARA source-code rules plus metadata rules. GuardDog 3.x supports ``pypi``, ``npm``,
``go``, ``crates``, ``rubygems``, ``github_action`` and ``extension``.

Scan JSON (``guarddog.analyzer.Analyzer.analyze``)::

    {"issues": int, "errors": {rule: msg}, "results": {rule: msg | [match] | None},
     "risk_score": {"score": 0-10, "label": "no_risks_detected|low|suspicious|high_risk"},
     "risks": [{"name", "severity", "threat_rule", "threat_description", "file_path", ...}]}

A GuardDog hit is a *heuristic* (``GUARDDOG_HEURISTIC``), never proof of malice;
confirmed malice comes from the OSSF ``MAL-*`` records.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from intel.models import Evidence
from vuln import confidence
from vuln.models import Component, FindingKind, Observation, Source

GUARDDOG = "guarddog"

# OSV ecosystem -> GuardDog sub-command [STANDARD: guarddog 3.x CLI]
GUARDDOG_ECOSYSTEMS: dict[str, str] = {
    "PyPI": "pypi",
    "npm": "npm",
    "Go": "go",
    "crates.io": "crates",
    "RubyGems": "rubygems",
    "GitHub Actions": "github_action",
}


def scan_argv(component: Component) -> list[str] | None:
    """Argv for one component, or ``None`` if GuardDog cannot scan its ecosystem."""
    sub = GUARDDOG_ECOSYSTEMS.get(component.ecosystem or "")
    if sub is None or not component.version:
        return None
    for value in (component.name, component.version):
        if value.startswith("-") or any(c.isspace() for c in value):
            raise ValueError(f"refusing GuardDog argument {value!r}")
    return [
        GUARDDOG,
        sub,
        "scan",
        component.name,
        "--version",
        component.version,
        "--output-format",
        "json",
    ]


def parse_scan(
    result: Mapping[str, Any] | None, *, component: Component, hosts: list[str]
) -> tuple[list[Observation], list[str]]:
    """Observations (one per host) for a risky package, plus GuardDog's own errors."""
    if not result:
        return [], []
    errors = [f"{rule}: {msg}" for rule, msg in sorted((result.get("errors") or {}).items())]
    risk = result.get("risk_score") or {}
    label = str(risk.get("label") or "no_risks_detected")
    conf = confidence.GUARDDOG_LABEL.get(label)
    if conf is None:
        return [], errors
    risks = [r for r in result.get("risks") or [] if isinstance(r, Mapping)]
    triggered = sorted(rule for rule, value in (result.get("results") or {}).items() if value)
    evidence = [
        Evidence(
            source="guarddog",
            kind="risk_score",
            value=f"label={label} score={risk.get('score')} rules={','.join(triggered) or '-'}",
            reference=component.label,
        )
    ]
    for item in risks[:5]:
        evidence.append(
            Evidence(
                source=f"guarddog:{item.get('threat_rule') or 'rule'}",
                kind="heuristic_match",
                value=f"{item.get('severity', '')} {item.get('name', '')}: "
                f"{item.get('threat_description', '')}".strip(),
                reference=str(item.get("file_path") or "") or None,
            )
        )
    observations = [
        Observation(
            kind=FindingKind.GUARDDOG_HEURISTIC,
            asset_fqdn=host,
            component=component,
            identifier="GUARDDOG",
            title=f"GuardDog {label.replace('_', ' ')}: {component.label}",
            source=Source.GUARDDOG,
            confidence=conf,
            severity={"high_risk": "HIGH", "suspicious": "MEDIUM"}.get(label, "LOW"),
            flags=("heuristic",),
            evidence=tuple(evidence),
            details={
                "label": label,
                "score": risk.get("score"),
                "rules": triggered,
                "mitre_tactics": sorted({t for r in risks for t in (r.get("mitre_tactics") or [])}),
            },
        )
        for host in hosts
    ]
    return observations, errors

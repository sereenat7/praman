"""Deterministic confidence for Phase 4 observations (``0.00-1.00``).

The confidence says how sure praman is that the reported issue really applies to
this component on this asset. It does not measure severity or likelihood.
Every value is **[JUDGEMENT]** until the evaluation harness calibrates it
(docs/Evaluation.md). The table version is stored in each run's summary.
"""

from __future__ import annotations

from typing import Final

VULN_CONFIDENCE_TABLE_VERSION: Final = "2026-12-18.1"

# Trivy: package identity from the SBOM, advisory from the distro / ecosystem DB.
TRIVY_OS_PACKAGE: Final = 0.97
"""Distro advisory compared against the exact installed NEVRA / Debian version."""
TRIVY_LANGUAGE_PACKAGE: Final = 0.95
"""Ecosystem advisory (GHSA, OSV, language DB) against the SBOM version."""
TRIVY_MISCONFIG: Final = 0.95
"""Static policy check over the IaC / Dockerfile content itself."""
PASSIVE_MISCONFIG: Final = 0.80
"""Cached HTTP/DNS evidence indicates a configuration weakness, without active verification."""

# Dependency-Track: depends on how the analyzer matched the component.
DTRACK_PURL_MATCH: Final = 0.95
"""OSV / GHSA / Snyk analyzers matching by purl and version range."""
DTRACK_CPE_MATCH: Final = 0.85
"""Internal analyzer matching NVD CPE ranges; vendor backports are invisible to it."""
DTRACK_LICENSE_VIOLATION: Final = 1.0
"""The SBOM declares the license; the policy result is deterministic."""

# GuardDog risk labels (heuristic: source-code YARA + metadata rules).
GUARDDOG_LABEL: Final[dict[str, float]] = {
    "high_risk": 0.80,
    "suspicious": 0.60,
    "low": 0.40,
}

# Nuclei on the lab scope: the template matched a live response.
NUCLEI_MATCH: Final = 0.90

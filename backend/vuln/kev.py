"""Known-exploited vulnerability catalogues: CISA KEV and ENISA EUVD "exploited".

* CISA KEV JSON feed: ``{"catalogVersion", "vulnerabilities": [{"cveID", "dateAdded",
  "knownRansomwareCampaignUse", ...}]}``
  (https://www.cisa.gov/known-exploited-vulnerabilities-catalog).
* ENISA EUVD exploited list (``/api/exploitedvulnerabilities``): records whose
  ``aliases`` field holds newline-separated identifiers (CVE, GHSA) and an
  ``exploitedSince`` timestamp.

``P_threat = 1.0`` for any CVE in either catalogue (Risk Scoring.md §2).
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import date, datetime
from typing import Any

from vuln.models import KevStatus

_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)


@dataclass
class KevCatalog:
    """Merged CISA + ENISA view, keyed by upper-cased CVE id."""

    entries: dict[str, KevStatus] = field(default_factory=dict)
    versions: dict[str, str] = field(default_factory=dict)
    """Catalogue version per source (``cisa`` -> ``catalogVersion``)."""

    def lookup(self, cve_ids: Iterable[str]) -> KevStatus:
        hits = [self.entries[c.upper()] for c in cve_ids if c.upper() in self.entries]
        if not hits:
            return KevStatus(in_kev=False)
        sources = tuple(sorted({s for h in hits for s in h.sources}))
        dates = [h.date_added for h in hits if h.date_added]
        ransomware = [h.known_ransomware_use for h in hits if h.known_ransomware_use is not None]
        return KevStatus(
            in_kev=True,
            sources=sources,
            date_added=min(dates) if dates else None,
            known_ransomware_use=any(ransomware) if ransomware else None,
        )

    def merge(self, cve: str, status: KevStatus) -> None:
        key = cve.upper()
        current = self.entries.get(key)
        if current is None:
            self.entries[key] = status
            return
        dates = [d for d in (current.date_added, status.date_added) if d]
        ransomware = [
            r for r in (current.known_ransomware_use, status.known_ransomware_use) if r is not None
        ]
        self.entries[key] = KevStatus(
            in_kev=True,
            sources=tuple(sorted(set(current.sources) | set(status.sources))),
            date_added=min(dates) if dates else None,
            known_ransomware_use=any(ransomware) if ransomware else None,
        )


def parse_cisa(document: Mapping[str, Any], catalog: KevCatalog | None = None) -> KevCatalog:
    catalog = catalog or KevCatalog()
    if "vulnerabilities" not in document:
        raise ValueError("CISA KEV feed has no 'vulnerabilities' array")
    for item in document["vulnerabilities"]:
        cve = str(item.get("cveID", "")).strip()
        if not _CVE.match(cve):
            continue
        added = item.get("dateAdded")
        ransomware = str(item.get("knownRansomwareCampaignUse", "")).strip().lower()
        catalog.merge(
            cve,
            KevStatus(
                in_kev=True,
                sources=("cisa",),
                date_added=date.fromisoformat(added) if added else None,
                known_ransomware_use=(
                    True if ransomware == "known" else False if ransomware == "unknown" else None
                ),
            ),
        )
    if version := document.get("catalogVersion"):
        catalog.versions["cisa"] = str(version)
    return catalog


_ENISA_DATE_FORMATS = ("%b %d, %Y, %I:%M:%S %p", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%d")


def _enisa_date(value: Any) -> date | None:
    if not value:
        return None
    text = str(value).strip()
    for fmt in _ENISA_DATE_FORMATS:
        try:
            return datetime.strptime(text, fmt).date()
        except ValueError:
            continue
    return None


def parse_enisa(
    records: Iterable[Mapping[str, Any]], catalog: KevCatalog | None = None
) -> KevCatalog:
    """ENISA EUVD exploited records; only CVE aliases are indexed."""
    catalog = catalog or KevCatalog()
    for record in records:
        aliases = re.split(r"[\s,]+", str(record.get("aliases") or ""))
        for alias in aliases:
            if _CVE.match(alias):
                catalog.merge(
                    alias,
                    KevStatus(
                        in_kev=True,
                        sources=("enisa",),
                        date_added=_enisa_date(record.get("exploitedSince")),
                    ),
                )
    return catalog

"""Normalized, redacted threat-lead and vendor-advisory contracts."""

from __future__ import annotations

import hashlib
import json
import re
from collections import defaultdict
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from enum import StrEnum
from typing import Any
from urllib.parse import urlparse, urlunsplit

from defusedxml.ElementTree import ParseError, fromstring
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

_SECRET_PATTERNS = (
    re.compile(r"(?i)(\b(?:password|passwd|secret|token|api[_-]?key)\b\s*[:=]\s*)[^\s,;]+"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,})\b"),
    re.compile(r"\b[a-f0-9]{32,}\b", re.IGNORECASE),
)


class LeadStatus(StrEnum):
    LEAD_UNCORROBORATED = "LEAD_UNCORROBORATED"
    CORROBORATED = "CORROBORATED"
    DISMISSED = "DISMISSED"


class AdvisoryStatus(StrEnum):
    OPEN = "OPEN"
    IN_REVIEW = "IN_REVIEW"
    REMEDIATION_IN_PROGRESS = "REMEDIATION_IN_PROGRESS"
    RESOLVED = "RESOLVED"
    ACCEPTED_RISK = "ACCEPTED_RISK"
    DISMISSED = "DISMISSED"


class VendorCriticality(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class ThreatLead(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    dedup_key: str = Field(pattern=r"^[a-f0-9]{64}$")
    lead_type: str
    source: str
    source_ref: str
    matched_term: str
    observed_at: AwareDatetime
    collected_at: AwareDatetime
    confidence: float = Field(ge=0.0, le=1.0)
    status: LeadStatus = LeadStatus.LEAD_UNCORROBORATED
    duplicate_count: int = Field(default=1, ge=1)
    duplicate_sources: tuple[str, ...] = ()
    evidence_excerpt: str
    secret_fingerprint: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")


class VendorAdvisory(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    dedup_key: str = Field(pattern=r"^[a-f0-9]{64}$")
    advisory_id: str = Field(min_length=1)
    vendor: str = Field(min_length=1)
    vendor_criticality: VendorCriticality
    title: str = Field(min_length=1)
    summary: str = ""
    source: str
    source_ref: str
    published_at: AwareDatetime | None = None
    collected_at: AwareDatetime
    cve_ids: tuple[str, ...] = ()
    affected_products: tuple[str, ...] = ()
    fixed_versions: tuple[str, ...] = ()
    signature_valid: bool = False
    hash_valid: bool = False
    status: AdvisoryStatus = AdvisoryStatus.OPEN


def redact_secrets(value: str) -> str:
    """Redact common credential forms before text enters logs or persistence."""
    redacted = value
    for pattern in _SECRET_PATTERNS:
        redacted = pattern.sub("[REDACTED]", redacted)
    return redacted[:1000]


def _fingerprint(*parts: str) -> str:
    material = "\x1f".join(part.strip().casefold() for part in parts)
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _matches_term(text: str, term: str) -> bool:
    escaped = re.escape(term.strip())
    return bool(escaped and re.search(rf"(?<![\w.-]){escaped}(?![\w.-])", text, re.IGNORECASE))


def _matched_term(text: str, terms: Sequence[str]) -> str | None:
    return next((term for term in terms if _matches_term(text, term)), None)


def _datetime(value: object, fallback: datetime) -> datetime:
    if not isinstance(value, str) or not value.strip():
        return fallback
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        try:
            parsed = parsedate_to_datetime(value.strip())
        except (TypeError, ValueError, OverflowError):
            return fallback
    if parsed.tzinfo is None:
        return fallback
    return parsed.astimezone(UTC)


def _source_link(value: object, fallback: str) -> str:
    if not isinstance(value, str):
        return fallback
    parsed = urlparse(value)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.netloc
        or parsed.username is not None
        or parsed.password is not None
    ):
        return fallback
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", ""))


def parse_stix_bundle(
    payload: Mapping[str, Any],
    *,
    terms: Sequence[str],
    source_ref: str,
    collected_at: datetime,
) -> list[ThreatLead]:
    objects = payload.get("objects")
    if not isinstance(objects, list):
        raise ValueError("STIX bundle must contain an objects array")
    leads: list[ThreatLead] = []
    for item in objects:
        if not isinstance(item, Mapping):
            continue
        text = " ".join(
            str(item.get(key, ""))
            for key in ("name", "description", "pattern", "labels", "aliases")
        )
        matched = _matched_term(text, terms)
        if matched is None:
            continue
        observed = _datetime(item.get("modified") or item.get("created"), collected_at)
        external_id = str(item.get("id") or "")
        refs = item.get("external_references")
        link = source_ref
        if isinstance(refs, list):
            for ref in refs:
                if isinstance(ref, Mapping) and ref.get("url"):
                    link = _source_link(ref["url"], source_ref)
                    break
        excerpt = f"STIX {item.get('type') or 'object'} matched configured term {matched}"
        leads.append(
            ThreatLead(
                dedup_key=_fingerprint("stix", external_id or excerpt, matched),
                lead_type=str(item.get("type") or "stix_indicator"),
                source="opencti_stix",
                source_ref=link,
                matched_term=matched,
                observed_at=observed,
                collected_at=collected_at,
                confidence=0.65,
                evidence_excerpt=excerpt,
            )
        )
    return leads


def _records(payload: object, keys: Sequence[str]) -> list[Mapping[str, Any]]:
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, Mapping)]
    if isinstance(payload, Mapping):
        for key in keys:
            records = payload.get(key)
            if isinstance(records, list):
                return [item for item in records if isinstance(item, Mapping)]
    raise ValueError("upstream feed must contain an array of records")


def parse_ransomware_claims(
    payload: object,
    *,
    provider: str,
    terms: Sequence[str],
    source_ref: str,
    collected_at: datetime,
) -> list[ThreatLead]:
    aliases = ("victims", "posts", "data", "results", "recentvictims")
    leads: list[ThreatLead] = []
    for item in _records(payload, aliases):
        text = " ".join(
            str(item.get(key, ""))
            for key in ("victim", "name", "title", "description", "domain", "website", "post_title")
        )
        matched = _matched_term(text, terms)
        if matched is None:
            continue
        observed = _datetime(
            item.get("published") or item.get("discovered") or item.get("date"), collected_at
        )
        identity = str(
            item.get("id") or item.get("victim") or item.get("name") or item.get("title") or text
        )
        link = _source_link(item.get("url") or item.get("link") or item.get("post_url"), source_ref)
        excerpt = f"{provider} claim matched configured term {matched}"
        leads.append(
            ThreatLead(
                dedup_key=_fingerprint(provider, identity, matched),
                lead_type="ransomware_claim",
                source=provider,
                source_ref=link,
                matched_term=matched,
                observed_at=observed,
                collected_at=collected_at,
                confidence=0.35,
                evidence_excerpt=excerpt,
            )
        )
    return leads


def parse_trufflehog_json(
    output: str,
    *,
    terms: Sequence[str],
    source_ref: str,
    collected_at: datetime,
    fingerprint_salt: str,
) -> list[ThreatLead]:
    leads: list[ThreatLead] = []
    for line in output.splitlines():
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError("TruffleHog returned malformed JSON output") from exc
        if not isinstance(item, Mapping):
            continue
        raw = str(item.get("Raw") or "")
        matched = _matched_term(raw, terms)
        if matched is None:
            continue
        metadata = item.get("SourceMetadata")
        metadata_data = metadata.get("Data") if isinstance(metadata, Mapping) else None
        git = metadata_data.get("Git") if isinstance(metadata_data, Mapping) else None
        git = git if isinstance(git, Mapping) else {}
        commit = str(git.get("commit") or "") if isinstance(git, Mapping) else ""
        path = str(git.get("file") or "") if isinstance(git, Mapping) else ""
        detector = str(item.get("DetectorName") or "unknown")
        fingerprint = hashlib.sha256(f"{fingerprint_salt}\x1f{raw}".encode()).hexdigest()
        leads.append(
            ThreatLead(
                dedup_key=_fingerprint("trufflehog", fingerprint, matched),
                lead_type="public_code_secret",
                source="trufflehog",
                source_ref=source_ref,
                matched_term=matched,
                observed_at=collected_at,
                collected_at=collected_at,
                confidence=0.55,
                evidence_excerpt=redact_secrets(
                    f"TruffleHog {detector} match in {path} at {commit} for {matched}"
                ),
                secret_fingerprint=fingerprint,
            )
        )
    return leads


def _csaf_product_names(document: Mapping[str, Any]) -> dict[str, str]:
    names: dict[str, str] = {}
    product_tree = document.get("product_tree")
    if not isinstance(product_tree, Mapping):
        return names
    products = product_tree.get("full_product_names")
    if isinstance(products, list):
        for product in products:
            if isinstance(product, Mapping) and product.get("product_id") and product.get("name"):
                names[str(product["product_id"])] = str(product["name"])
    return names


def parse_csaf_document(
    document: Mapping[str, Any],
    *,
    vendor: str,
    criticality: VendorCriticality,
    source_ref: str,
    collected_at: datetime,
    signature_valid: bool,
    hash_valid: bool,
) -> VendorAdvisory:
    metadata = document.get("document")
    if not isinstance(metadata, Mapping):
        raise ValueError("CSAF document is missing its document object")
    version = str(metadata.get("csaf_version") or "")
    if version not in {"2.0", "2.1"}:
        raise ValueError(f"unsupported CSAF version: {version or '<missing>'}")
    tracking = metadata.get("tracking")
    if not isinstance(tracking, Mapping):
        raise ValueError("CSAF document is missing tracking metadata")
    advisory_id = str(tracking.get("id") or "").strip()
    title = str(metadata.get("title") or "").strip()
    if not advisory_id or not title:
        raise ValueError("CSAF document requires a tracking id and title")
    summary = str(metadata.get("notes", [{}])[0].get("text", "")) if metadata.get("notes") else ""
    published = _datetime(
        tracking.get("initial_release_date") or tracking.get("current_release_date"), collected_at
    )
    references: list[str] = []
    cve_ids: set[str] = set()
    products = _csaf_product_names(document)
    affected: set[str] = set()
    fixed: set[str] = set()
    vulnerabilities = document.get("vulnerabilities")
    if isinstance(vulnerabilities, list):
        for vulnerability in vulnerabilities:
            if not isinstance(vulnerability, Mapping):
                continue
            cve = vulnerability.get("cve")
            if isinstance(cve, str) and cve.upper().startswith("CVE-"):
                cve_ids.add(cve.upper())
            for reference in vulnerability.get("references", []):
                if isinstance(reference, Mapping) and reference.get("url"):
                    references.append(_source_link(reference["url"], source_ref))
            status = vulnerability.get("product_status")
            if not isinstance(status, Mapping):
                continue
            for key, destination in (("known_affected", affected), ("first_affected", affected)):
                ids = status.get(key, [])
                if isinstance(ids, list):
                    destination.update(
                        products.get(str(product_id), str(product_id)) for product_id in ids
                    )
            ids = status.get("fixed", [])
            if isinstance(ids, list):
                fixed.update(products.get(str(product_id), str(product_id)) for product_id in ids)
    digest = hashlib.sha256(
        json.dumps(document, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return VendorAdvisory(
        dedup_key=_fingerprint(vendor, advisory_id, digest),
        advisory_id=advisory_id,
        vendor=vendor,
        vendor_criticality=criticality,
        title=title,
        summary=redact_secrets(summary),
        source="csaf",
        source_ref=references[0] if references else source_ref,
        published_at=published,
        collected_at=collected_at,
        cve_ids=tuple(sorted(cve_ids)),
        affected_products=tuple(sorted(affected)),
        fixed_versions=tuple(sorted(fixed)),
        signature_valid=signature_valid,
        hash_valid=hash_valid,
    )


def parse_vendor_rss(
    content: bytes,
    *,
    vendor: str,
    criticality: VendorCriticality,
    source_ref: str,
    collected_at: datetime,
) -> list[VendorAdvisory]:
    try:
        root = fromstring(content)
    except ParseError as exc:
        raise ValueError("vendor advisory feed is not valid RSS/Atom XML") from exc
    advisories: list[VendorAdvisory] = []
    for item in root.iter():
        if item.tag.rsplit("}", 1)[-1].lower() not in {"item", "entry"}:
            continue
        values: dict[str, str] = {}
        for child in item:
            key = child.tag.rsplit("}", 1)[-1].lower()
            if key == "link" and child.attrib.get("href"):
                values[key] = child.attrib["href"]
            elif child.text:
                values[key] = child.text.strip()
        title = values.get("title", "").strip()
        if not title:
            continue
        link = _source_link(values.get("link"), source_ref)
        content_text = values.get("description") or values.get("summary") or title
        identifier = values.get("guid") or values.get("id") or link
        published = _datetime(
            values.get("pubdate") or values.get("published") or values.get("updated"), collected_at
        )
        digest = hashlib.sha256(content_text.encode("utf-8")).hexdigest()
        advisories.append(
            VendorAdvisory(
                dedup_key=_fingerprint(vendor, identifier, digest),
                advisory_id=identifier,
                vendor=vendor,
                vendor_criticality=criticality,
                title=redact_secrets(title),
                summary=redact_secrets(content_text),
                source="vendor_rss",
                source_ref=link,
                published_at=published,
                collected_at=collected_at,
            )
        )
    return advisories


def parse_status_page(
    payload: object,
    *,
    vendor: str,
    criticality: VendorCriticality,
    source_ref: str,
    collected_at: datetime,
) -> list[VendorAdvisory]:
    incidents = _records(payload, ("incidents", "components", "results"))
    advisories: list[VendorAdvisory] = []
    for item in incidents:
        incident_id = str(item.get("id") or item.get("name") or "")
        title = str(item.get("name") or item.get("title") or "").strip()
        if not incident_id or not title:
            continue
        updates = item.get("incident_updates")
        summary = ""
        if isinstance(updates, list):
            summary = next(
                (
                    str(update["body"])
                    for update in updates
                    if isinstance(update, Mapping) and update.get("body")
                ),
                "",
            )
        if not summary:
            summary = str(item.get("body") or item.get("impact") or "")
        raw_status = str(item.get("status") or "").casefold()
        if raw_status in {"resolved", "completed"}:
            status = AdvisoryStatus.RESOLVED
        elif raw_status in {"monitoring", "identified"}:
            status = AdvisoryStatus.REMEDIATION_IN_PROGRESS
        elif raw_status in {"investigating", "postmortem"}:
            status = AdvisoryStatus.IN_REVIEW
        else:
            status = AdvisoryStatus.OPEN
        advisories.append(
            VendorAdvisory(
                dedup_key=_fingerprint("status_page", vendor, incident_id),
                advisory_id=incident_id,
                vendor=vendor,
                vendor_criticality=criticality,
                title=title,
                summary=redact_secrets(summary),
                source="status_page",
                source_ref=_source_link(
                    item.get("shortlink") or item.get("url") or item.get("link"), source_ref
                ),
                published_at=_datetime(item.get("created_at") or item.get("created"), collected_at),
                collected_at=collected_at,
                status=status,
            )
        )
    return advisories


def deduplicate_leads(leads: Sequence[ThreatLead]) -> tuple[list[ThreatLead], float]:
    """Keep the highest-confidence observation per deterministic key."""
    selected: dict[str, ThreatLead] = {}
    counts: defaultdict[str, int] = defaultdict(int)
    sources: defaultdict[str, set[str]] = defaultdict(set)
    for lead in leads:
        counts[lead.dedup_key] += lead.duplicate_count
        sources[lead.dedup_key].update(lead.duplicate_sources or (lead.source,))
        existing = selected.get(lead.dedup_key)
        if existing is None or lead.confidence > existing.confidence:
            selected[lead.dedup_key] = lead
    total_observations = sum(lead.duplicate_count for lead in leads)
    duplicate_rate = (
        (total_observations - len(selected)) / total_observations if total_observations else 0.0
    )
    normalized = [
        selected[key].model_copy(
            update={
                "duplicate_count": counts[key],
                "duplicate_sources": tuple(sorted(sources[key])),
            }
        )
        for key in selected
    ]
    return sorted(normalized, key=lambda lead: lead.dedup_key), duplicate_rate

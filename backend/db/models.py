"""PostgreSQL schema: immutable snapshots, structural diffs, evidence ledger, RBI audit trail.

Mirrors ``docs/architecture.md`` section 3. Snapshot tables are written once per
scan run and never updated; ``audit_logs`` is additionally protected by
database triggers and revoked privileges (see the initial Alembic migration).
"""

from __future__ import annotations

import uuid
from datetime import datetime
from enum import StrEnum
from typing import Any, ClassVar

import sqlalchemy as sa
from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Enum,
    Float,
    ForeignKey,
    Index,
    Integer,
    MetaData,
    Text,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

NAMING_CONVENTION: dict[str, str] = {
    "ix": "ix_%(table_name)s_%(column_0_N_name)s",
    "uq": "uq_%(table_name)s_%(column_0_N_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


class Base(DeclarativeBase):
    metadata = MetaData(naming_convention=NAMING_CONVENTION)
    type_annotation_map: ClassVar[dict[Any, Any]] = {dict[str, Any]: JSONB}


class ScanMode(StrEnum):
    A = "A"
    B = "B"


class ScanStatus(StrEnum):
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    PARTIAL = "PARTIAL"
    FAILED = "FAILED"
    BLOCKED_BY_POLICY = "BLOCKED_BY_POLICY"


class ApiProtocol(StrEnum):
    REST = "REST"
    SOAP = "SOAP"
    GRAPHQL = "GraphQL"


class ChangeType(StrEnum):
    ADDED = "ADDED"
    REMOVED = "REMOVED"
    MODIFIED = "MODIFIED"


def _pg_enum(enum_cls: type[StrEnum], name: str) -> Enum:
    return Enum(
        enum_cls,
        name=name,
        values_callable=lambda members: [m.value for m in members],
        validate_strings=True,
    )


def _uuid_pk() -> Mapped[uuid.UUID]:
    return mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
    )


def _confidence(column: str, *, nullable: bool = False) -> CheckConstraint:
    guard = f"{column} >= 0.0 AND {column} <= 1.0"
    if nullable:
        guard = f"{column} IS NULL OR ({guard})"
    return CheckConstraint(guard, name=f"{column}_range")


def _risk(column: str) -> CheckConstraint:
    return CheckConstraint(
        f"{column} IS NULL OR ({column} >= 0.0 AND {column} <= 100.0)", name=f"{column}_range"
    )


class ScanRun(Base):
    __tablename__ = "scan_runs"

    id: Mapped[uuid.UUID] = _uuid_pk()
    target_scope: Mapped[str] = mapped_column(Text, nullable=False)
    mode: Mapped[ScanMode] = mapped_column(_pg_enum(ScanMode, "scan_mode"), nullable=False)
    policy_hash: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(
        Text, nullable=False, server_default=ScanStatus.PENDING.value
    )
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    summary: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    """Run statistics, skipped sources and the confidence-table version (Phase 3)."""

    __table_args__ = (
        CheckConstraint(
            "status IN ('PENDING','RUNNING','COMPLETED','PARTIAL','FAILED','BLOCKED_BY_POLICY')",
            name="status_valid",
        ),
        CheckConstraint("char_length(policy_hash) = 64", name="policy_hash_sha256"),
        Index("ix_scan_runs_started_at", "started_at"),
    )

    assets: Mapped[list[AssetSnapshot]] = relationship(back_populates="run")


class AssetSnapshot(Base):
    __tablename__ = "asset_snapshots"

    id: Mapped[uuid.UUID] = _uuid_pk()
    run_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("scan_runs.id", ondelete="RESTRICT"), nullable=False
    )
    fqdn: Mapped[str] = mapped_column(Text, nullable=False)
    ip: Mapped[str | None] = mapped_column(Text)
    asn: Mapped[str | None] = mapped_column(Text)
    environment: Mapped[str | None] = mapped_column(Text)
    env_confidence: Mapped[float | None] = mapped_column(Float)
    env_tier: Mapped[str | None] = mapped_column(Text)
    is_shadow: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("false"))
    attribution_source: Mapped[str | None] = mapped_column(Text)
    risk_score: Mapped[float | None] = mapped_column(Float)
    raw_hash: Mapped[str] = mapped_column(Text, nullable=False)
    attribution_confidence: Mapped[float | None] = mapped_column(Float)
    internet_facing: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("false")
    )
    infra: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    """T1.2 profile: IPs/ASN, CDN, WAF, cloud, DNS security records, TLS certificates."""
    evidence: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )

    __table_args__ = (
        _confidence("env_confidence", nullable=True),
        _confidence("attribution_confidence", nullable=True),
        _risk("risk_score"),
        Index("ix_asset_snapshots_run_id_fqdn", "run_id", "fqdn"),
    )

    run: Mapped[ScanRun] = relationship(back_populates="assets")


class ApiSnapshot(Base):
    __tablename__ = "api_snapshots"

    id: Mapped[uuid.UUID] = _uuid_pk()
    run_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("scan_runs.id", ondelete="RESTRICT"), nullable=False
    )
    asset_fqdn: Mapped[str] = mapped_column(Text, nullable=False)
    protocol: Mapped[ApiProtocol] = mapped_column(
        _pg_enum(ApiProtocol, "api_protocol"), nullable=False
    )
    base_path: Mapped[str] = mapped_column(Text, nullable=False)
    version: Mapped[str | None] = mapped_column(Text)
    auth_type: Mapped[str | None] = mapped_column(Text)
    exposure: Mapped[str | None] = mapped_column(Text)
    is_documented: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("false")
    )
    is_shadow: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("false"))
    spec_diff: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    name: Mapped[str | None] = mapped_column(Text)
    confidence: Mapped[float | None] = mapped_column(Float)
    evidence: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )

    __table_args__ = (
        _confidence("confidence", nullable=True),
        Index("ix_api_snapshots_run_id_asset_fqdn", "run_id", "asset_fqdn"),
    )


class TechDetection(Base):
    __tablename__ = "tech_detections"

    id: Mapped[uuid.UUID] = _uuid_pk()
    run_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("scan_runs.id", ondelete="RESTRICT"), nullable=False
    )
    asset_fqdn: Mapped[str] = mapped_column(Text, nullable=False)
    category: Mapped[str] = mapped_column(Text, nullable=False)
    product: Mapped[str] = mapped_column(Text, nullable=False)
    version: Mapped[str | None] = mapped_column(Text)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    source_layer: Mapped[str] = mapped_column(Text, nullable=False)
    evidence: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )

    __table_args__ = (
        # T3.1: deterministic tiered confidence 0.40-1.00.
        CheckConstraint("confidence >= 0.40 AND confidence <= 1.0", name="confidence_range"),
        Index("ix_tech_detections_run_id_asset_fqdn", "run_id", "asset_fqdn"),
    )


class CveFinding(Base):
    __tablename__ = "cve_findings"

    id: Mapped[uuid.UUID] = _uuid_pk()
    run_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("scan_runs.id", ondelete="RESTRICT"), nullable=False
    )
    cve_id: Mapped[str] = mapped_column(Text, nullable=False)
    product: Mapped[str] = mapped_column(Text, nullable=False)
    version: Mapped[str | None] = mapped_column(Text)
    cvss: Mapped[float | None] = mapped_column(Float)
    epss: Mapped[float | None] = mapped_column(Float)
    in_kev: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("false"))
    applicable: Mapped[bool | None] = mapped_column(Boolean)
    ai_verdict: Mapped[str | None] = mapped_column(Text)
    vex_status: Mapped[str | None] = mapped_column(Text)
    risk_score: Mapped[float | None] = mapped_column(Float)

    __table_args__ = (
        CheckConstraint("cvss IS NULL OR (cvss >= 0.0 AND cvss <= 10.0)", name="cvss_range"),
        _confidence("epss", nullable=True),
        _risk("risk_score"),
        CheckConstraint(
            r"cve_id ~ '^(CVE-[0-9]{4}-[0-9]{4,}|GHSA-.+|OSV-.+)$'", name="cve_id_format"
        ),
        Index("ix_cve_findings_run_id_cve_id", "run_id", "cve_id"),
    )


class SnapshotDiff(Base):
    __tablename__ = "snapshot_diffs"

    id: Mapped[uuid.UUID] = _uuid_pk()
    prev_run_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("scan_runs.id", ondelete="RESTRICT")
    )
    curr_run_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("scan_runs.id", ondelete="RESTRICT"), nullable=False
    )
    entity_type: Mapped[str] = mapped_column(Text, nullable=False)
    change_type: Mapped[ChangeType] = mapped_column(
        _pg_enum(ChangeType, "change_type"), nullable=False
    )
    summary: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (Index("ix_snapshot_diffs_curr_run_id", "curr_run_id"),)


class Finding(Base):
    """Phase 4: Deduplicated findings per run with multi-source evidence.

    One row per unique issue per run. The dedup_key is deterministic per finding kind
    (Architecture §3.3). primary_source and primary_confidence come from the highest-
    confidence observation; all observations are retained in sources/evidence.
    """

    __tablename__ = "findings"

    id: Mapped[uuid.UUID] = _uuid_pk()
    run_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("scan_runs.id", ondelete="RESTRICT"), nullable=False
    )
    kind: Mapped[str] = mapped_column(Text, nullable=False)
    dedup_key: Mapped[str] = mapped_column(Text, nullable=False)
    asset_name: Mapped[str] = mapped_column(Text, nullable=False)
    component_name: Mapped[str | None] = mapped_column(Text)
    component_version: Mapped[str | None] = mapped_column(Text)
    component_purl: Mapped[str | None] = mapped_column(Text)
    identifier: Mapped[str] = mapped_column(Text, nullable=False)
    """CVE-*, MAL-*, check id, or advisory id."""
    primary_source: Mapped[str] = mapped_column(Text, nullable=False)
    primary_confidence: Mapped[float] = mapped_column(Float, nullable=False)
    sources: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    duplicate_count: Mapped[int] = mapped_column(
        sa.Integer, nullable=False, server_default=text("1")
    )
    evidence: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    # CVE-specific fields (nullable for other kinds)
    cvss_base: Mapped[Any | None] = mapped_column(sa.NUMERIC)
    cvss_vector: Mapped[str | None] = mapped_column(Text)
    epss: Mapped[Any | None] = mapped_column(sa.NUMERIC)
    in_kev: Mapped[bool] = mapped_column(Boolean, server_default=text("false"))
    kev_sources: Mapped[list[str] | None] = mapped_column(sa.ARRAY(Text))
    vex_state: Mapped[str | None] = mapped_column(Text)
    vex_accepted_by: Mapped[str | None] = mapped_column(Text)
    vex_accepted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    ai_applicability_probability: Mapped[Any | None] = mapped_column(sa.NUMERIC)
    ai_justification: Mapped[str | None] = mapped_column(Text)
    fixed_versions: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        _confidence("primary_confidence"),
        CheckConstraint(
            "cvss_base IS NULL OR (cvss_base >= 0.0 AND cvss_base <= 10.0)",
            name="cvss_base_range",
        ),
        CheckConstraint(
            "epss IS NULL OR (epss >= 0.0 AND epss <= 1.0)",
            name="epss_range",
        ),
        CheckConstraint(
            "ai_applicability_probability IS NULL OR "
            "(ai_applicability_probability >= 0.0 AND ai_applicability_probability <= 1.0)",
            name="ai_applicability_range",
        ),
        CheckConstraint("duplicate_count >= 1", name="duplicate_count_positive"),
        sa.UniqueConstraint("run_id", "dedup_key", name="uq_findings_run_dedup"),
        Index("ix_findings_run_id", "run_id"),
        Index("ix_findings_kind", "kind"),
        Index("ix_findings_identifier", "identifier"),
    )


class RemediationGuidance(Base):
    """Phase 4: Remediation guidance per finding (fixed versions + AI controls)."""

    __tablename__ = "remediation_guidance"

    id: Mapped[uuid.UUID] = _uuid_pk()
    finding_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("findings.id", ondelete="CASCADE"), nullable=False
    )
    recommended_version: Mapped[str | None] = mapped_column(Text)
    compensating_controls: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    generated_by: Mapped[str] = mapped_column(Text, nullable=False)
    model_id: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        CheckConstraint("generated_by IN ('llm', 'rule')", name="generated_by_valid"),
        sa.UniqueConstraint("finding_id", name="uq_remediation_guidance_finding"),
        Index("ix_remediation_guidance_finding_id", "finding_id"),
    )

    finding: Mapped[Finding] = relationship()


class EnvFeedback(Base):
    """Phase 4: Analyst-verified environment labels for SetFit training."""

    __tablename__ = "env_feedback"

    id: Mapped[uuid.UUID] = _uuid_pk()
    asset_fqdn: Mapped[str] = mapped_column(Text, nullable=False)
    environment: Mapped[str] = mapped_column(Text, nullable=False)
    verified_by: Mapped[str] = mapped_column(Text, nullable=False)
    verified_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    features: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )

    __table_args__ = (
        CheckConstraint(
            "environment IN ('Prod', 'UAT', 'QA', 'Dev', 'Test', 'Sandbox')",
            name="environment_valid",
        ),
        Index("ix_env_feedback_asset_fqdn", "asset_fqdn"),
        Index("ix_env_feedback_verified_at", "verified_at"),
    )


class EnvironmentClassification(Base):
    """Append-only automated environment result for one asset in one scan run."""

    __tablename__ = "environment_classifications"

    id: Mapped[uuid.UUID] = _uuid_pk()
    run_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("scan_runs.id", ondelete="RESTRICT"), nullable=False
    )
    asset_fqdn: Mapped[str] = mapped_column(Text, nullable=False)
    environment: Mapped[str] = mapped_column(Text, nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    classifier_tier: Mapped[str] = mapped_column(Text, nullable=False)
    details: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        _confidence("confidence"),
        CheckConstraint(
            "environment IN ('Prod', 'UAT', 'QA', 'Dev', 'Test', 'Sandbox', "
            "'Unclassified (Low Confidence)')",
            name="environment_valid",
        ),
        sa.UniqueConstraint("run_id", "asset_fqdn", name="uq_env_classification_run_asset"),
        Index("ix_environment_classifications_run_id", "run_id"),
    )


class ThreatLeadRow(Base):
    """Uncorroborated threat-intelligence observations; raw secrets are never stored."""

    __tablename__ = "threat_leads"

    id: Mapped[uuid.UUID] = _uuid_pk()
    run_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("scan_runs.id", ondelete="RESTRICT"), nullable=False
    )
    dedup_key: Mapped[str] = mapped_column(Text, nullable=False)
    lead_type: Mapped[str] = mapped_column(Text, nullable=False)
    source: Mapped[str] = mapped_column(Text, nullable=False)
    source_ref: Mapped[str] = mapped_column(Text, nullable=False)
    matched_term: Mapped[str] = mapped_column(Text, nullable=False)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    status: Mapped[str] = mapped_column(Text, nullable=False)
    duplicate_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("1"))
    evidence_excerpt: Mapped[str] = mapped_column(Text, nullable=False)
    secret_fingerprint: Mapped[str | None] = mapped_column(Text)
    duplicate_sources: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        _confidence("confidence"),
        CheckConstraint(
            "status IN ('LEAD_UNCORROBORATED','CORROBORATED','DISMISSED')",
            name="status_valid",
        ),
        CheckConstraint("duplicate_count >= 1", name="duplicate_count_positive"),
        sa.UniqueConstraint("run_id", "dedup_key", name="uq_threat_leads_run_dedup"),
        Index("ix_threat_leads_run_id", "run_id"),
        Index("ix_threat_leads_status", "status"),
    )


class ThreatLeadStatusEvent(Base):
    """Append-only analyst decision history for one threat lead."""

    __tablename__ = "threat_lead_status_events"

    id: Mapped[uuid.UUID] = _uuid_pk()
    lead_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("threat_leads.id", ondelete="RESTRICT"), nullable=False
    )
    previous_status: Mapped[str | None] = mapped_column(Text)
    status: Mapped[str] = mapped_column(Text, nullable=False)
    actor: Mapped[str] = mapped_column(Text, nullable=False)
    note: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        CheckConstraint(
            "status IN ('LEAD_UNCORROBORATED','CORROBORATED','DISMISSED')",
            name="status_valid",
        ),
        Index("ix_threat_lead_status_events_lead_id", "lead_id"),
    )


class VendorSnapshot(Base):
    """Vendor criticality and aliases declared in the tenant-controlled catalog."""

    __tablename__ = "vendor_snapshots"

    id: Mapped[uuid.UUID] = _uuid_pk()
    run_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("scan_runs.id", ondelete="RESTRICT"), nullable=False
    )
    name: Mapped[str] = mapped_column(Text, nullable=False)
    criticality: Mapped[str] = mapped_column(Text, nullable=False)
    aliases: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        CheckConstraint(
            "criticality IN ('critical','high','medium','low')", name="criticality_valid"
        ),
        sa.UniqueConstraint("run_id", "name", name="uq_vendor_snapshots_run_name"),
        Index("ix_vendor_snapshots_run_id", "run_id"),
    )


class VendorAdvisoryRow(Base):
    """Verified or explicitly unverified vendor advisory evidence."""

    __tablename__ = "vendor_advisories"

    id: Mapped[uuid.UUID] = _uuid_pk()
    run_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("scan_runs.id", ondelete="RESTRICT"), nullable=False
    )
    dedup_key: Mapped[str] = mapped_column(Text, nullable=False)
    advisory_id: Mapped[str] = mapped_column(Text, nullable=False)
    vendor: Mapped[str] = mapped_column(Text, nullable=False)
    vendor_criticality: Mapped[str] = mapped_column(Text, nullable=False)
    title: Mapped[str] = mapped_column(Text, nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    source: Mapped[str] = mapped_column(Text, nullable=False)
    source_ref: Mapped[str] = mapped_column(Text, nullable=False)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    cve_ids: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    affected_products: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    fixed_versions: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    signature_valid: Mapped[bool] = mapped_column(Boolean, nullable=False)
    hash_valid: Mapped[bool] = mapped_column(Boolean, nullable=False)
    status: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        CheckConstraint(
            "vendor_criticality IN ('critical','high','medium','low')",
            name="vendor_criticality_valid",
        ),
        CheckConstraint(
            "status IN ('OPEN','IN_REVIEW','REMEDIATION_IN_PROGRESS','RESOLVED',"
            "'ACCEPTED_RISK','DISMISSED')",
            name="status_valid",
        ),
        sa.UniqueConstraint("run_id", "dedup_key", name="uq_vendor_advisories_run_dedup"),
        Index("ix_vendor_advisories_run_id", "run_id"),
        Index("ix_vendor_advisories_vendor", "vendor"),
    )


class VendorAdvisoryStatusEvent(Base):
    """Append-only remediation state history for one vendor advisory."""

    __tablename__ = "vendor_advisory_status_events"

    id: Mapped[uuid.UUID] = _uuid_pk()
    advisory_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("vendor_advisories.id", ondelete="RESTRICT"), nullable=False
    )
    previous_status: Mapped[str | None] = mapped_column(Text)
    status: Mapped[str] = mapped_column(Text, nullable=False)
    actor: Mapped[str] = mapped_column(Text, nullable=False)
    note: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        CheckConstraint(
            "status IN ('OPEN','IN_REVIEW','REMEDIATION_IN_PROGRESS','RESOLVED',"
            "'ACCEPTED_RISK','DISMISSED')",
            name="status_valid",
        ),
        Index("ix_vendor_advisory_status_events_advisory_id", "advisory_id"),
    )


class ScoreRecordRow(Base):
    """Phase 6: one append-only scoring result per finding (Risk Scoring.md section 7).

    Rescoring (new EPSS/KEV/VEX/BIA) adds a row; earlier rows keep their original inputs.
    Every factor is an exact ``NUMERIC``.
    """

    __tablename__ = "score_records"

    id: Mapped[uuid.UUID] = _uuid_pk()
    run_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("scan_runs.id", ondelete="RESTRICT"), nullable=False
    )
    finding_ref: Mapped[str] = mapped_column(Text, nullable=False)
    """The human-readable dedup key, never an internal id."""
    kind: Mapped[str] = mapped_column(Text, nullable=False)
    identifier: Mapped[str] = mapped_column(Text, nullable=False)
    asset_name: Mapped[str | None] = mapped_column(Text)
    status: Mapped[str] = mapped_column(Text, nullable=False)
    tier: Mapped[str | None] = mapped_column(Text)
    exploitation: Mapped[str | None] = mapped_column(Text)
    automatable: Mapped[str | None] = mapped_column(Text)
    technical_impact: Mapped[str | None] = mapped_column(Text)
    mission_well_being: Mapped[str | None] = mapped_column(Text)
    decision_sources: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    p_threat: Mapped[Any] = mapped_column(sa.NUMERIC, nullable=False)
    exposure: Mapped[Any] = mapped_column(sa.NUMERIC, nullable=False)
    ai_applicability: Mapped[Any] = mapped_column(sa.NUMERIC, nullable=False)
    p_reach: Mapped[Any] = mapped_column(sa.NUMERIC, nullable=False)
    cvss_be: Mapped[Any] = mapped_column(sa.NUMERIC, nullable=False)
    b_blast: Mapped[Any] = mapped_column(sa.NUMERIC, nullable=False)
    expected_risk: Mapped[Any] = mapped_column(sa.NUMERIC, nullable=False)
    expected_risk_without_ai: Mapped[Any] = mapped_column(sa.NUMERIC, nullable=False)
    shown_risk: Mapped[int] = mapped_column(Integer, nullable=False)
    flags: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[]'::jsonb")
    )
    targets: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[]'::jsonb")
    )
    attack_path: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[]'::jsonb")
    )
    in_kev: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("false"))
    epss: Mapped[Any | None] = mapped_column(sa.NUMERIC)
    rules_version: Mapped[str] = mapped_column(Text, nullable=False)
    rules_sha256: Mapped[str] = mapped_column(Text, nullable=False)
    bia_version: Mapped[str] = mapped_column(Text, nullable=False)
    scored_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        CheckConstraint(
            "expected_risk >= 0 AND expected_risk <= 100 AND "
            "expected_risk_without_ai >= 0 AND expected_risk_without_ai <= 100",
            name="expected_risk_range",
        ),
        CheckConstraint(
            "p_threat BETWEEN 0 AND 1 AND exposure BETWEEN 0 AND 1 AND "
            "ai_applicability BETWEEN 0 AND 1 AND p_reach BETWEEN 0 AND 1 AND "
            "b_blast BETWEEN 0 AND 1",
            name="probability_range",
        ),
        CheckConstraint("cvss_be >= 0 AND cvss_be <= 10", name="cvss_be_range"),
        CheckConstraint("shown_risk >= 0 AND shown_risk <= 100", name="shown_risk_range"),
        CheckConstraint("status IN ('Open','Suppressed','Resolved')", name="status_valid"),
        CheckConstraint(
            "tier IS NULL OR tier IN ('Act','Attend','Track*','Track')", name="tier_valid"
        ),
        CheckConstraint("char_length(rules_sha256) = 64", name="rules_sha256_length"),
        Index("ix_score_records_run_id_finding_ref", "run_id", "finding_ref"),
        Index("ix_score_records_finding_ref_scored_at", "finding_ref", "scored_at"),
    )


class BiaSnapshotRow(Base):
    """Phase 6: the BIA and trust-link document a run was scored with (one per run)."""

    __tablename__ = "bia_snapshots"

    id: Mapped[uuid.UUID] = _uuid_pk()
    run_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("scan_runs.id", ondelete="RESTRICT"), nullable=False
    )
    version: Mapped[str] = mapped_column(Text, nullable=False)
    document: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (sa.UniqueConstraint("run_id", name="uq_bia_snapshots_run_id"),)


class VexEvent(Base):
    """Phase 6/8: an analyst-accepted VEX statement. Current state is the latest event.

    Only a human can write here (the API requires the analyst or admin role). The LLM and the
    backport reconciler only ever *draft* statements inside ``findings.evidence``.
    """

    __tablename__ = "vex_events"

    id: Mapped[uuid.UUID] = _uuid_pk()
    dedup_key: Mapped[str] = mapped_column(Text, nullable=False)
    state: Mapped[str] = mapped_column(Text, nullable=False)
    justification: Mapped[str] = mapped_column(Text, nullable=False)
    actor: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        CheckConstraint(
            "state IN ('not_affected','fixed','affected','under_investigation')",
            name="state_valid",
        ),
        CheckConstraint("char_length(justification) >= 5", name="justification_present"),
        Index("ix_vex_events_dedup_key_created_at", "dedup_key", "created_at"),
    )


class FindingStatusEvent(Base):
    """Phase 8: append-only remediation status history for a finding."""

    __tablename__ = "finding_status_events"

    id: Mapped[uuid.UUID] = _uuid_pk()
    dedup_key: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(Text, nullable=False)
    actor: Mapped[str] = mapped_column(Text, nullable=False)
    note: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        CheckConstraint(
            "status IN ('OPEN','IN_PROGRESS','MITIGATED','RISK_ACCEPTED','CLOSED')",
            name="status_valid",
        ),
        Index("ix_finding_status_events_dedup_key_created_at", "dedup_key", "created_at"),
    )


class WebhookDelivery(Base):
    """Phase 6: one SIEM/Jira/ServiceNow webhook attempt (payload hash only, not the payload)."""

    __tablename__ = "webhook_deliveries"

    id: Mapped[uuid.UUID] = _uuid_pk()
    run_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("scan_runs.id", ondelete="RESTRICT")
    )
    event_type: Mapped[str] = mapped_column(Text, nullable=False)
    target_host: Mapped[str] = mapped_column(Text, nullable=False)
    payload_sha256: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(Text, nullable=False)
    http_status: Mapped[int | None] = mapped_column(Integer)
    detail: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        CheckConstraint("status IN ('SENT','FAILED','SKIPPED')", name="status_valid"),
        CheckConstraint("char_length(payload_sha256) = 64", name="payload_sha256_length"),
        Index("ix_webhook_deliveries_run_id", "run_id"),
    )


class EvaluationRun(Base):
    """Phase 7: one persisted baseline-vs-platform benchmark report (append-only)."""

    __tablename__ = "evaluation_runs"

    id: Mapped[uuid.UUID] = _uuid_pk()
    dataset_version: Mapped[str] = mapped_column(Text, nullable=False)
    dataset_sha256: Mapped[str] = mapped_column(Text, nullable=False)
    seed: Mapped[int] = mapped_column(sa.BigInteger, nullable=False)
    split: Mapped[str] = mapped_column(Text, nullable=False)
    rules_version: Mapped[str] = mapped_column(Text, nullable=False)
    rules_sha256: Mapped[str] = mapped_column(Text, nullable=False)
    llm_mode: Mapped[str] = mapped_column(Text, nullable=False)
    report: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    report_sha256: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        CheckConstraint("split IN ('tune','test')", name="split_valid"),
        CheckConstraint("char_length(report_sha256) = 64", name="report_sha256_length"),
        Index("ix_evaluation_runs_created_at", "created_at"),
    )


class AuditLog(Base):
    """Append-only RBI audit ledger. UPDATE/DELETE/TRUNCATE are blocked in the database.

    ``details`` extends the architecture's column set so that policy violations
    carry their machine-readable reason (violation code, tool, policy hash).
    """

    __tablename__ = "audit_logs"

    id: Mapped[uuid.UUID] = _uuid_pk()
    actor: Mapped[str] = mapped_column(Text, nullable=False)
    role: Mapped[str] = mapped_column(Text, nullable=False)
    action: Mapped[str] = mapped_column(Text, nullable=False)
    resource: Mapped[str] = mapped_column(Text, nullable=False)
    policy_enforced: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("false")
    )
    details: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (Index("ix_audit_logs_created_at", "created_at"),)


APPEND_ONLY_TABLES: tuple[str, ...] = (
    AuditLog.__tablename__,
    ScanRun.__tablename__,
    AssetSnapshot.__tablename__,
    ApiSnapshot.__tablename__,
    TechDetection.__tablename__,
    CveFinding.__tablename__,
    SnapshotDiff.__tablename__,
    Finding.__tablename__,
    RemediationGuidance.__tablename__,
    EnvFeedback.__tablename__,
    EnvironmentClassification.__tablename__,
    ThreatLeadRow.__tablename__,
    ThreatLeadStatusEvent.__tablename__,
    VendorSnapshot.__tablename__,
    VendorAdvisoryRow.__tablename__,
    VendorAdvisoryStatusEvent.__tablename__,
    ScoreRecordRow.__tablename__,
    BiaSnapshotRow.__tablename__,
    VexEvent.__tablename__,
    FindingStatusEvent.__tablename__,
    WebhookDelivery.__tablename__,
    EvaluationRun.__tablename__,
)
"""Tables whose rows may never be deleted. ``audit_logs`` additionally rejects UPDATE."""

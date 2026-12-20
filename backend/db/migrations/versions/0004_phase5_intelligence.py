"""Phase 5 threat leads and vendor advisory evidence.

Revision ID: 0004_phase5_intelligence
Revises: 0003_phase4_findings
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0004_phase5_intelligence"
down_revision: str | None = "0003_phase4_findings"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _uuid_pk() -> sa.Column[object]:
    return sa.Column(
        "id",
        postgresql.UUID(as_uuid=True),
        primary_key=True,
        server_default=sa.text("gen_random_uuid()"),
    )


def _jsonb(name: str) -> sa.Column[object]:
    return sa.Column(
        name, postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")
    )


def upgrade() -> None:
    op.create_table(
        "threat_leads",
        _uuid_pk(),
        sa.Column("run_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("dedup_key", sa.Text(), nullable=False),
        sa.Column("lead_type", sa.Text(), nullable=False),
        sa.Column("source", sa.Text(), nullable=False),
        sa.Column("source_ref", sa.Text(), nullable=False),
        sa.Column("matched_term", sa.Text(), nullable=False),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("collected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("status", sa.Text(), nullable=False),
        sa.Column("duplicate_count", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("evidence_excerpt", sa.Text(), nullable=False),
        sa.Column("secret_fingerprint", sa.Text()),
        _jsonb("duplicate_sources"),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.ForeignKeyConstraint(["run_id"], ["scan_runs.id"], ondelete="RESTRICT"),
        sa.CheckConstraint("confidence >= 0.0 AND confidence <= 1.0", name="confidence_range"),
        sa.CheckConstraint(
            "status IN ('LEAD_UNCORROBORATED','CORROBORATED','DISMISSED')", name="status_valid"
        ),
        sa.CheckConstraint("duplicate_count >= 1", name="duplicate_count_positive"),
        sa.CheckConstraint(
            "secret_fingerprint IS NULL OR secret_fingerprint ~ '^[a-f0-9]{64}$'",
            name="fingerprint_sha256",
        ),
        sa.UniqueConstraint("run_id", "dedup_key", name="uq_threat_leads_run_dedup"),
    )
    op.create_index("ix_threat_leads_run_id", "threat_leads", ["run_id"])
    op.create_index("ix_threat_leads_status", "threat_leads", ["status"])

    op.create_table(
        "threat_lead_status_events",
        _uuid_pk(),
        sa.Column("lead_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("previous_status", sa.Text()),
        sa.Column("status", sa.Text(), nullable=False),
        sa.Column("actor", sa.Text(), nullable=False),
        sa.Column("note", sa.Text()),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.ForeignKeyConstraint(["lead_id"], ["threat_leads.id"], ondelete="RESTRICT"),
        sa.CheckConstraint(
            "status IN ('LEAD_UNCORROBORATED','CORROBORATED','DISMISSED')", name="status_valid"
        ),
    )
    op.create_index(
        "ix_threat_lead_status_events_lead_id", "threat_lead_status_events", ["lead_id"]
    )

    op.create_table(
        "vendor_snapshots",
        _uuid_pk(),
        sa.Column("run_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("criticality", sa.Text(), nullable=False),
        _jsonb("aliases"),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.ForeignKeyConstraint(["run_id"], ["scan_runs.id"], ondelete="RESTRICT"),
        sa.CheckConstraint(
            "criticality IN ('critical','high','medium','low')", name="criticality_valid"
        ),
        sa.UniqueConstraint("run_id", "name", name="uq_vendor_snapshots_run_name"),
    )
    op.create_index("ix_vendor_snapshots_run_id", "vendor_snapshots", ["run_id"])

    op.create_table(
        "vendor_advisories",
        _uuid_pk(),
        sa.Column("run_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("dedup_key", sa.Text(), nullable=False),
        sa.Column("advisory_id", sa.Text(), nullable=False),
        sa.Column("vendor", sa.Text(), nullable=False),
        sa.Column("vendor_criticality", sa.Text(), nullable=False),
        sa.Column("title", sa.Text(), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("source", sa.Text(), nullable=False),
        sa.Column("source_ref", sa.Text(), nullable=False),
        sa.Column("published_at", sa.DateTime(timezone=True)),
        sa.Column("collected_at", sa.DateTime(timezone=True), nullable=False),
        _jsonb("cve_ids"),
        _jsonb("affected_products"),
        _jsonb("fixed_versions"),
        sa.Column("signature_valid", sa.Boolean(), nullable=False),
        sa.Column("hash_valid", sa.Boolean(), nullable=False),
        sa.Column("status", sa.Text(), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.ForeignKeyConstraint(["run_id"], ["scan_runs.id"], ondelete="RESTRICT"),
        sa.CheckConstraint(
            "vendor_criticality IN ('critical','high','medium','low')",
            name="vendor_criticality_valid",
        ),
        sa.CheckConstraint(
            "status IN ('OPEN','IN_REVIEW','REMEDIATION_IN_PROGRESS','RESOLVED',"
            "'ACCEPTED_RISK','DISMISSED')",
            name="status_valid",
        ),
        sa.UniqueConstraint("run_id", "dedup_key", name="uq_vendor_advisories_run_dedup"),
    )
    op.create_index("ix_vendor_advisories_run_id", "vendor_advisories", ["run_id"])
    op.create_index("ix_vendor_advisories_vendor", "vendor_advisories", ["vendor"])

    op.create_table(
        "vendor_advisory_status_events",
        _uuid_pk(),
        sa.Column("advisory_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("previous_status", sa.Text()),
        sa.Column("status", sa.Text(), nullable=False),
        sa.Column("actor", sa.Text(), nullable=False),
        sa.Column("note", sa.Text()),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.ForeignKeyConstraint(["advisory_id"], ["vendor_advisories.id"], ondelete="RESTRICT"),
        sa.CheckConstraint(
            "status IN ('OPEN','IN_REVIEW','REMEDIATION_IN_PROGRESS','RESOLVED',"
            "'ACCEPTED_RISK','DISMISSED')",
            name="status_valid",
        ),
    )
    op.create_index(
        "ix_vendor_advisory_status_events_advisory_id",
        "vendor_advisory_status_events",
        ["advisory_id"],
    )

    for table in (
        "threat_leads",
        "threat_lead_status_events",
        "vendor_snapshots",
        "vendor_advisories",
        "vendor_advisory_status_events",
    ):
        op.execute(
            f"""
            CREATE TRIGGER {table}_no_update_delete
            BEFORE UPDATE OR DELETE ON {table}
            FOR EACH ROW EXECUTE FUNCTION praman_reject_mutation();
            """
        )
        op.execute(
            f"""
            CREATE TRIGGER {table}_no_truncate
            BEFORE TRUNCATE ON {table}
            FOR EACH STATEMENT EXECUTE FUNCTION praman_reject_mutation();
            """
        )
        op.execute(f"REVOKE UPDATE, DELETE, TRUNCATE ON {table} FROM PUBLIC;")


def downgrade() -> None:
    for table in (
        "vendor_advisory_status_events",
        "vendor_advisories",
        "vendor_snapshots",
        "threat_lead_status_events",
        "threat_leads",
    ):
        op.execute(f"DROP TRIGGER IF EXISTS {table}_no_truncate ON {table};")
        op.execute(f"DROP TRIGGER IF EXISTS {table}_no_update_delete ON {table};")
    op.drop_index("ix_vendor_advisory_status_events_advisory_id", "vendor_advisory_status_events")
    op.drop_table("vendor_advisory_status_events")
    op.drop_index("ix_vendor_advisories_vendor", "vendor_advisories")
    op.drop_index("ix_vendor_advisories_run_id", "vendor_advisories")
    op.drop_table("vendor_advisories")
    op.drop_index("ix_vendor_snapshots_run_id", "vendor_snapshots")
    op.drop_table("vendor_snapshots")
    op.drop_index("ix_threat_lead_status_events_lead_id", "threat_lead_status_events")
    op.drop_table("threat_lead_status_events")
    op.drop_index("ix_threat_leads_status", "threat_leads")
    op.drop_index("ix_threat_leads_run_id", "threat_leads")
    op.drop_table("threat_leads")

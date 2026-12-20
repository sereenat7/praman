"""Phase 6 scoring records, BIA snapshots, VEX and finding-status events, webhook log.

Revision ID: 0005_phase6_scoring
Revises: 0004_phase5_intelligence
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0005_phase6_scoring"
down_revision: str | None = "0004_phase5_intelligence"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TABLES = (
    "score_records",
    "bia_snapshots",
    "vex_events",
    "finding_status_events",
    "webhook_deliveries",
)


def _uuid_pk() -> sa.Column[object]:
    return sa.Column(
        "id",
        postgresql.UUID(as_uuid=True),
        primary_key=True,
        server_default=sa.text("gen_random_uuid()"),
    )


def _jsonb(name: str, default: str = "'{}'::jsonb") -> sa.Column[object]:
    return sa.Column(name, postgresql.JSONB(), nullable=False, server_default=sa.text(default))


def _created_at(name: str = "created_at") -> sa.Column[object]:
    return sa.Column(name, sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now())


def upgrade() -> None:
    op.create_table(
        "score_records",
        _uuid_pk(),
        sa.Column("run_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("finding_ref", sa.Text(), nullable=False),
        sa.Column("kind", sa.Text(), nullable=False),
        sa.Column("identifier", sa.Text(), nullable=False),
        sa.Column("asset_name", sa.Text()),
        sa.Column("status", sa.Text(), nullable=False),
        sa.Column("tier", sa.Text()),
        sa.Column("exploitation", sa.Text()),
        sa.Column("automatable", sa.Text()),
        sa.Column("technical_impact", sa.Text()),
        sa.Column("mission_well_being", sa.Text()),
        _jsonb("decision_sources"),
        sa.Column("p_threat", sa.NUMERIC(), nullable=False),
        sa.Column("exposure", sa.NUMERIC(), nullable=False),
        sa.Column("ai_applicability", sa.NUMERIC(), nullable=False),
        sa.Column("p_reach", sa.NUMERIC(), nullable=False),
        sa.Column("cvss_be", sa.NUMERIC(), nullable=False),
        sa.Column("b_blast", sa.NUMERIC(), nullable=False),
        sa.Column("expected_risk", sa.NUMERIC(), nullable=False),
        sa.Column("expected_risk_without_ai", sa.NUMERIC(), nullable=False),
        sa.Column("shown_risk", sa.Integer(), nullable=False),
        _jsonb("flags", "'[]'::jsonb"),
        _jsonb("targets", "'[]'::jsonb"),
        _jsonb("attack_path", "'[]'::jsonb"),
        sa.Column("in_kev", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("epss", sa.NUMERIC()),
        sa.Column("rules_version", sa.Text(), nullable=False),
        sa.Column("rules_sha256", sa.Text(), nullable=False),
        sa.Column("bia_version", sa.Text(), nullable=False),
        _created_at("scored_at"),
        sa.ForeignKeyConstraint(["run_id"], ["scan_runs.id"], ondelete="RESTRICT"),
        sa.CheckConstraint(
            "expected_risk >= 0 AND expected_risk <= 100 AND "
            "expected_risk_without_ai >= 0 AND expected_risk_without_ai <= 100",
            name="expected_risk_range",
        ),
        sa.CheckConstraint(
            "p_threat BETWEEN 0 AND 1 AND exposure BETWEEN 0 AND 1 AND "
            "ai_applicability BETWEEN 0 AND 1 AND p_reach BETWEEN 0 AND 1 AND "
            "b_blast BETWEEN 0 AND 1",
            name="probability_range",
        ),
        sa.CheckConstraint("cvss_be >= 0 AND cvss_be <= 10", name="cvss_be_range"),
        sa.CheckConstraint("shown_risk >= 0 AND shown_risk <= 100", name="shown_risk_range"),
        sa.CheckConstraint("status IN ('Open','Suppressed','Resolved')", name="status_valid"),
        sa.CheckConstraint(
            "tier IS NULL OR tier IN ('Act','Attend','Track*','Track')", name="tier_valid"
        ),
        sa.CheckConstraint("char_length(rules_sha256) = 64", name="rules_sha256_length"),
    )
    op.create_index(
        "ix_score_records_run_id_finding_ref", "score_records", ["run_id", "finding_ref"]
    )
    op.create_index(
        "ix_score_records_finding_ref_scored_at", "score_records", ["finding_ref", "scored_at"]
    )

    op.create_table(
        "bia_snapshots",
        _uuid_pk(),
        sa.Column("run_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("version", sa.Text(), nullable=False),
        _jsonb("document"),
        _created_at(),
        sa.ForeignKeyConstraint(["run_id"], ["scan_runs.id"], ondelete="RESTRICT"),
        sa.UniqueConstraint("run_id", name="uq_bia_snapshots_run_id"),
    )

    op.create_table(
        "vex_events",
        _uuid_pk(),
        sa.Column("dedup_key", sa.Text(), nullable=False),
        sa.Column("state", sa.Text(), nullable=False),
        sa.Column("justification", sa.Text(), nullable=False),
        sa.Column("actor", sa.Text(), nullable=False),
        _created_at(),
        sa.CheckConstraint(
            "state IN ('not_affected','fixed','affected','under_investigation')",
            name="state_valid",
        ),
        sa.CheckConstraint("char_length(justification) >= 5", name="justification_present"),
    )
    op.create_index("ix_vex_events_dedup_key_created_at", "vex_events", ["dedup_key", "created_at"])

    op.create_table(
        "finding_status_events",
        _uuid_pk(),
        sa.Column("dedup_key", sa.Text(), nullable=False),
        sa.Column("status", sa.Text(), nullable=False),
        sa.Column("actor", sa.Text(), nullable=False),
        sa.Column("note", sa.Text()),
        _created_at(),
        sa.CheckConstraint(
            "status IN ('OPEN','IN_PROGRESS','MITIGATED','RISK_ACCEPTED','CLOSED')",
            name="status_valid",
        ),
    )
    op.create_index(
        "ix_finding_status_events_dedup_key_created_at",
        "finding_status_events",
        ["dedup_key", "created_at"],
    )

    op.create_table(
        "webhook_deliveries",
        _uuid_pk(),
        sa.Column("run_id", postgresql.UUID(as_uuid=True)),
        sa.Column("event_type", sa.Text(), nullable=False),
        sa.Column("target_host", sa.Text(), nullable=False),
        sa.Column("payload_sha256", sa.Text(), nullable=False),
        sa.Column("status", sa.Text(), nullable=False),
        sa.Column("http_status", sa.Integer()),
        sa.Column("detail", sa.Text()),
        _created_at(),
        sa.ForeignKeyConstraint(["run_id"], ["scan_runs.id"], ondelete="RESTRICT"),
        sa.CheckConstraint("status IN ('SENT','FAILED','SKIPPED')", name="status_valid"),
        sa.CheckConstraint("char_length(payload_sha256) = 64", name="payload_sha256_length"),
    )
    op.create_index("ix_webhook_deliveries_run_id", "webhook_deliveries", ["run_id"])

    for table in TABLES:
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
    for table in TABLES:
        op.execute(f"DROP TRIGGER IF EXISTS {table}_no_truncate ON {table};")
        op.execute(f"DROP TRIGGER IF EXISTS {table}_no_update_delete ON {table};")
    op.drop_index("ix_webhook_deliveries_run_id", "webhook_deliveries")
    op.drop_table("webhook_deliveries")
    op.drop_index("ix_finding_status_events_dedup_key_created_at", "finding_status_events")
    op.drop_table("finding_status_events")
    op.drop_index("ix_vex_events_dedup_key_created_at", "vex_events")
    op.drop_table("vex_events")
    op.drop_table("bia_snapshots")
    op.drop_index("ix_score_records_finding_ref_scored_at", "score_records")
    op.drop_index("ix_score_records_run_id_finding_ref", "score_records")
    op.drop_table("score_records")

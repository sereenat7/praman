"""Initial schema: scan runs, immutable snapshots, diffs and append-only audit ledger.

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-15
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0001_initial_schema"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

SNAPSHOT_TABLES = (
    "scan_runs",
    "asset_snapshots",
    "api_snapshots",
    "tech_detections",
    "cve_findings",
    "snapshot_diffs",
)

scan_mode = postgresql.ENUM("A", "B", name="scan_mode", create_type=False)
api_protocol = postgresql.ENUM("REST", "SOAP", "GraphQL", name="api_protocol", create_type=False)
change_type = postgresql.ENUM("ADDED", "REMOVED", "MODIFIED", name="change_type", create_type=False)


def _uuid_pk() -> sa.Column[object]:
    return sa.Column(
        "id",
        postgresql.UUID(as_uuid=True),
        primary_key=True,
        server_default=sa.text("gen_random_uuid()"),
    )


def _run_col(name: str = "run_id", *, nullable: bool = False) -> sa.Column[object]:
    return sa.Column(name, postgresql.UUID(as_uuid=True), nullable=nullable)


def _run_fk(table: str, column: str = "run_id") -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint(
        [column],
        ["scan_runs.id"],
        name=f"fk_{table}_{column}_scan_runs",
        ondelete="RESTRICT",
    )


def upgrade() -> None:
    bind = op.get_bind()
    scan_mode.create(bind, checkfirst=True)
    api_protocol.create(bind, checkfirst=True)
    change_type.create(bind, checkfirst=True)

    op.create_table(
        "scan_runs",
        _uuid_pk(),
        sa.Column("target_scope", sa.Text(), nullable=False),
        sa.Column("mode", scan_mode, nullable=False),
        sa.Column("policy_hash", sa.Text(), nullable=False),
        sa.Column("status", sa.Text(), nullable=False, server_default="PENDING"),
        sa.Column(
            "started_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.Column("completed_at", sa.DateTime(timezone=True)),
        sa.CheckConstraint(
            "status IN ('PENDING','RUNNING','COMPLETED','PARTIAL','FAILED','BLOCKED_BY_POLICY')",
            name="ck_scan_runs_status_valid",
        ),
        sa.CheckConstraint("char_length(policy_hash) = 64", name="ck_scan_runs_policy_hash_sha256"),
        sa.PrimaryKeyConstraint("id", name="pk_scan_runs"),
    )
    op.create_index("ix_scan_runs_started_at", "scan_runs", ["started_at"])

    op.create_table(
        "asset_snapshots",
        _uuid_pk(),
        _run_col(),
        sa.Column("fqdn", sa.Text(), nullable=False),
        sa.Column("ip", sa.Text()),
        sa.Column("asn", sa.Text()),
        sa.Column("environment", sa.Text()),
        sa.Column("env_confidence", sa.Float()),
        sa.Column("env_tier", sa.Text()),
        sa.Column("is_shadow", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("attribution_source", sa.Text()),
        sa.Column("risk_score", sa.Float()),
        sa.Column("raw_hash", sa.Text(), nullable=False),
        sa.CheckConstraint(
            "env_confidence IS NULL OR (env_confidence >= 0.0 AND env_confidence <= 1.0)",
            name="ck_asset_snapshots_env_confidence_range",
        ),
        sa.CheckConstraint(
            "risk_score IS NULL OR (risk_score >= 0.0 AND risk_score <= 100.0)",
            name="ck_asset_snapshots_risk_score_range",
        ),
        _run_fk("asset_snapshots"),
        sa.PrimaryKeyConstraint("id", name="pk_asset_snapshots"),
    )
    op.create_index("ix_asset_snapshots_run_id_fqdn", "asset_snapshots", ["run_id", "fqdn"])

    op.create_table(
        "api_snapshots",
        _uuid_pk(),
        _run_col(),
        sa.Column("asset_fqdn", sa.Text(), nullable=False),
        sa.Column("protocol", api_protocol, nullable=False),
        sa.Column("base_path", sa.Text(), nullable=False),
        sa.Column("version", sa.Text()),
        sa.Column("auth_type", sa.Text()),
        sa.Column("exposure", sa.Text()),
        sa.Column("is_documented", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("is_shadow", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("spec_diff", postgresql.JSONB()),
        _run_fk("api_snapshots"),
        sa.PrimaryKeyConstraint("id", name="pk_api_snapshots"),
    )
    op.create_index("ix_api_snapshots_run_id_asset_fqdn", "api_snapshots", ["run_id", "asset_fqdn"])

    op.create_table(
        "tech_detections",
        _uuid_pk(),
        _run_col(),
        sa.Column("asset_fqdn", sa.Text(), nullable=False),
        sa.Column("category", sa.Text(), nullable=False),
        sa.Column("product", sa.Text(), nullable=False),
        sa.Column("version", sa.Text()),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("source_layer", sa.Text(), nullable=False),
        sa.Column(
            "evidence", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")
        ),
        sa.CheckConstraint(
            "confidence >= 0.40 AND confidence <= 1.0",
            name="ck_tech_detections_confidence_range",
        ),
        _run_fk("tech_detections"),
        sa.PrimaryKeyConstraint("id", name="pk_tech_detections"),
    )
    op.create_index(
        "ix_tech_detections_run_id_asset_fqdn", "tech_detections", ["run_id", "asset_fqdn"]
    )

    op.create_table(
        "cve_findings",
        _uuid_pk(),
        _run_col(),
        sa.Column("cve_id", sa.Text(), nullable=False),
        sa.Column("product", sa.Text(), nullable=False),
        sa.Column("version", sa.Text()),
        sa.Column("cvss", sa.Float()),
        sa.Column("epss", sa.Float()),
        sa.Column("in_kev", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("applicable", sa.Boolean()),
        sa.Column("ai_verdict", sa.Text()),
        sa.Column("vex_status", sa.Text()),
        sa.Column("risk_score", sa.Float()),
        sa.CheckConstraint(
            "cvss IS NULL OR (cvss >= 0.0 AND cvss <= 10.0)", name="ck_cve_findings_cvss_range"
        ),
        sa.CheckConstraint(
            "epss IS NULL OR (epss >= 0.0 AND epss <= 1.0)", name="ck_cve_findings_epss_range"
        ),
        sa.CheckConstraint(
            "risk_score IS NULL OR (risk_score >= 0.0 AND risk_score <= 100.0)",
            name="ck_cve_findings_risk_score_range",
        ),
        sa.CheckConstraint(
            r"cve_id ~ '^(CVE-[0-9]{4}-[0-9]{4,}|GHSA-.+|OSV-.+)$'",
            name="ck_cve_findings_cve_id_format",
        ),
        _run_fk("cve_findings"),
        sa.PrimaryKeyConstraint("id", name="pk_cve_findings"),
    )
    op.create_index("ix_cve_findings_run_id_cve_id", "cve_findings", ["run_id", "cve_id"])

    op.create_table(
        "snapshot_diffs",
        _uuid_pk(),
        _run_col("prev_run_id", nullable=True),
        _run_col("curr_run_id"),
        sa.Column("entity_type", sa.Text(), nullable=False),
        sa.Column("change_type", change_type, nullable=False),
        sa.Column(
            "summary", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")
        ),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        _run_fk("snapshot_diffs", "prev_run_id"),
        _run_fk("snapshot_diffs", "curr_run_id"),
        sa.PrimaryKeyConstraint("id", name="pk_snapshot_diffs"),
    )
    op.create_index("ix_snapshot_diffs_curr_run_id", "snapshot_diffs", ["curr_run_id"])

    op.create_table(
        "audit_logs",
        _uuid_pk(),
        sa.Column("actor", sa.Text(), nullable=False),
        sa.Column("role", sa.Text(), nullable=False),
        sa.Column("action", sa.Text(), nullable=False),
        sa.Column("resource", sa.Text(), nullable=False),
        sa.Column("policy_enforced", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column(
            "details", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")
        ),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.PrimaryKeyConstraint("id", name="pk_audit_logs"),
    )
    op.create_index("ix_audit_logs_created_at", "audit_logs", ["created_at"])

    # ---------------------------------------------------------------- immutability guards
    op.execute(
        """
        CREATE OR REPLACE FUNCTION praman_reject_mutation() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'praman: % on % is forbidden (immutable ledger)', TG_OP, TG_TABLE_NAME
                USING ERRCODE = 'insufficient_privilege';
        END;
        $$;
        """
    )
    # audit_logs: no UPDATE, DELETE or TRUNCATE — ever.
    op.execute(
        """
        CREATE TRIGGER audit_logs_no_update_delete
        BEFORE UPDATE OR DELETE ON audit_logs
        FOR EACH ROW EXECUTE FUNCTION praman_reject_mutation();
        """
    )
    op.execute(
        """
        CREATE TRIGGER audit_logs_no_truncate
        BEFORE TRUNCATE ON audit_logs
        FOR EACH STATEMENT EXECUTE FUNCTION praman_reject_mutation();
        """
    )
    op.execute("REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs FROM PUBLIC;")
    # Snapshot history: rows may be enriched within a run but never deleted.
    for table in SNAPSHOT_TABLES:
        op.execute(
            f"""
            CREATE TRIGGER {table}_no_delete
            BEFORE DELETE ON {table}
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


def downgrade() -> None:
    for table in reversed(SNAPSHOT_TABLES):
        op.execute(f"DROP TRIGGER IF EXISTS {table}_no_truncate ON {table};")
        op.execute(f"DROP TRIGGER IF EXISTS {table}_no_delete ON {table};")
    op.execute("DROP TRIGGER IF EXISTS audit_logs_no_truncate ON audit_logs;")
    op.execute("DROP TRIGGER IF EXISTS audit_logs_no_update_delete ON audit_logs;")
    op.drop_index("ix_audit_logs_created_at", table_name="audit_logs")
    op.drop_table("audit_logs")
    op.drop_index("ix_snapshot_diffs_curr_run_id", table_name="snapshot_diffs")
    op.drop_table("snapshot_diffs")
    op.drop_index("ix_cve_findings_run_id_cve_id", table_name="cve_findings")
    op.drop_table("cve_findings")
    op.drop_index("ix_tech_detections_run_id_asset_fqdn", table_name="tech_detections")
    op.drop_table("tech_detections")
    op.drop_index("ix_api_snapshots_run_id_asset_fqdn", table_name="api_snapshots")
    op.drop_table("api_snapshots")
    op.drop_index("ix_asset_snapshots_run_id_fqdn", table_name="asset_snapshots")
    op.drop_table("asset_snapshots")
    op.drop_index("ix_scan_runs_started_at", table_name="scan_runs")
    op.drop_table("scan_runs")
    op.execute("DROP FUNCTION IF EXISTS praman_reject_mutation();")
    change_type.drop(op.get_bind(), checkfirst=True)
    api_protocol.drop(op.get_bind(), checkfirst=True)
    scan_mode.drop(op.get_bind(), checkfirst=True)

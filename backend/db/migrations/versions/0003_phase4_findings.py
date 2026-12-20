"""Phase 4: findings, remediation guidance, and environment feedback tables.

Additive schema for Phase 4 (Environment Classification & Vulnerability Intelligence):

* ``findings``: deduplicated issues per run with multi-source evidence
* ``remediation_guidance``: fixed versions and LLM-generated compensating controls
* ``env_feedback``: analyst-verified environment labels for SetFit training

All tables remain append-only (no DELETE/TRUNCATE). Existing snapshot tables
unchanged.

Revision ID: 0003_phase4_findings
Revises: 0002_phase3_evidence
Create Date: 2026-12-18
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0003_phase4_findings"
down_revision: str | None = "0002_phase3_evidence"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _jsonb(name: str) -> sa.Column[object]:
    return sa.Column(
        name, postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")
    )


def _uuid_pk() -> sa.Column[object]:
    return sa.Column(
        "id",
        postgresql.UUID(as_uuid=True),
        primary_key=True,
        server_default=sa.text("gen_random_uuid()"),
    )


def upgrade() -> None:
    # Phase 4: Findings table (deterministic deduplication output)
    op.create_table(
        "findings",
        _uuid_pk(),
        sa.Column("run_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("kind", sa.Text(), nullable=False),
        sa.Column("dedup_key", sa.Text(), nullable=False),
        sa.Column("asset_name", sa.Text(), nullable=False),
        sa.Column("component_name", sa.Text()),
        sa.Column("component_version", sa.Text()),
        sa.Column("component_purl", sa.Text()),
        sa.Column("identifier", sa.Text(), nullable=False),
        sa.Column("primary_source", sa.Text(), nullable=False),
        sa.Column("primary_confidence", sa.Float(), nullable=False),
        _jsonb("sources"),
        sa.Column("duplicate_count", sa.Integer(), nullable=False, server_default="1"),
        _jsonb("evidence"),
        sa.Column("cvss_base", postgresql.NUMERIC()),
        sa.Column("cvss_vector", sa.Text()),
        sa.Column("epss", postgresql.NUMERIC()),
        sa.Column("in_kev", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("kev_sources", postgresql.ARRAY(sa.Text())),
        sa.Column("vex_state", sa.Text()),
        sa.Column("vex_accepted_by", sa.Text()),
        sa.Column("vex_accepted_at", sa.DateTime(timezone=True)),
        sa.Column("ai_applicability_probability", postgresql.NUMERIC()),
        sa.Column("ai_justification", sa.Text()),
        _jsonb("fixed_versions"),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.ForeignKeyConstraint(["run_id"], ["scan_runs.id"], ondelete="RESTRICT"),
        sa.CheckConstraint(
            "primary_confidence >= 0.0 AND primary_confidence <= 1.0",
            name="primary_confidence_range",
        ),
        sa.CheckConstraint(
            "cvss_base IS NULL OR (cvss_base >= 0.0 AND cvss_base <= 10.0)",
            name="cvss_base_range",
        ),
        sa.CheckConstraint(
            "epss IS NULL OR (epss >= 0.0 AND epss <= 1.0)",
            name="epss_range",
        ),
        sa.CheckConstraint(
            "ai_applicability_probability IS NULL OR "
            "(ai_applicability_probability >= 0.0 AND ai_applicability_probability <= 1.0)",
            name="ai_applicability_range",
        ),
        sa.CheckConstraint("duplicate_count >= 1", name="duplicate_count_positive"),
        sa.UniqueConstraint("run_id", "dedup_key", name="uq_findings_run_dedup"),
    )
    op.create_index("ix_findings_run_id", "findings", ["run_id"])
    op.create_index("ix_findings_kind", "findings", ["kind"])
    op.create_index("ix_findings_identifier", "findings", ["identifier"])

    # Phase 4: Remediation guidance
    op.create_table(
        "remediation_guidance",
        _uuid_pk(),
        sa.Column("finding_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("recommended_version", sa.Text()),
        _jsonb("compensating_controls"),
        sa.Column("generated_by", sa.Text(), nullable=False),
        sa.Column("model_id", sa.Text()),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.ForeignKeyConstraint(["finding_id"], ["findings.id"], ondelete="RESTRICT"),
        sa.CheckConstraint(
            "generated_by IN ('llm', 'rule')",
            name="generated_by_valid",
        ),
        sa.UniqueConstraint("finding_id", name="uq_remediation_guidance_finding"),
    )
    op.create_index("ix_remediation_guidance_finding_id", "remediation_guidance", ["finding_id"])

    # Phase 4: Environment classification feedback
    op.create_table(
        "env_feedback",
        _uuid_pk(),
        sa.Column("asset_fqdn", sa.Text(), nullable=False),
        sa.Column("environment", sa.Text(), nullable=False),
        sa.Column("verified_by", sa.Text(), nullable=False),
        sa.Column(
            "verified_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        _jsonb("features"),
        sa.CheckConstraint(
            "environment IN ('Prod', 'UAT', 'QA', 'Dev', 'Test', 'Sandbox')",
            name="environment_valid",
        ),
    )
    op.create_index("ix_env_feedback_asset_fqdn", "env_feedback", ["asset_fqdn"])
    op.create_index("ix_env_feedback_verified_at", "env_feedback", ["verified_at"])

    op.create_table(
        "environment_classifications",
        _uuid_pk(),
        sa.Column("run_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("asset_fqdn", sa.Text(), nullable=False),
        sa.Column("environment", sa.Text(), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("classifier_tier", sa.Text(), nullable=False),
        _jsonb("details"),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.ForeignKeyConstraint(["run_id"], ["scan_runs.id"], ondelete="RESTRICT"),
        sa.CheckConstraint("confidence >= 0.0 AND confidence <= 1.0", name="confidence_range"),
        sa.CheckConstraint(
            "environment IN ('Prod', 'UAT', 'QA', 'Dev', 'Test', 'Sandbox', "
            "'Unclassified (Low Confidence)')",
            name="environment_valid",
        ),
        sa.UniqueConstraint("run_id", "asset_fqdn", name="uq_env_classification_run_asset"),
    )
    op.create_index(
        "ix_environment_classifications_run_id", "environment_classifications", ["run_id"]
    )

    for table in (
        "findings",
        "remediation_guidance",
        "env_feedback",
        "environment_classifications",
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
        "environment_classifications",
        "env_feedback",
        "remediation_guidance",
        "findings",
    ):
        op.execute(f"DROP TRIGGER IF EXISTS {table}_no_truncate ON {table};")
        op.execute(f"DROP TRIGGER IF EXISTS {table}_no_update_delete ON {table};")
    op.drop_index("ix_environment_classifications_run_id", "environment_classifications")
    op.drop_table("environment_classifications")
    op.drop_index("ix_env_feedback_verified_at", "env_feedback")
    op.drop_index("ix_env_feedback_asset_fqdn", "env_feedback")
    op.drop_table("env_feedback")

    op.drop_index("ix_remediation_guidance_finding_id", "remediation_guidance")
    op.drop_table("remediation_guidance")

    op.drop_index("ix_findings_identifier", "findings")
    op.drop_index("ix_findings_kind", "findings")
    op.drop_index("ix_findings_run_id", "findings")
    op.drop_table("findings")

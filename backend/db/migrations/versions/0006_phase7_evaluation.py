"""Phase 7 persisted evaluation reports.

Revision ID: 0006_phase7_evaluation
Revises: 0005_phase6_scoring
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0006_phase7_evaluation"
down_revision: str | None = "0005_phase6_scoring"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "evaluation_runs",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("dataset_version", sa.Text(), nullable=False),
        sa.Column("dataset_sha256", sa.Text(), nullable=False),
        sa.Column("seed", sa.BigInteger(), nullable=False),
        sa.Column("split", sa.Text(), nullable=False),
        sa.Column("rules_version", sa.Text(), nullable=False),
        sa.Column("rules_sha256", sa.Text(), nullable=False),
        sa.Column("llm_mode", sa.Text(), nullable=False),
        sa.Column(
            "report", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")
        ),
        sa.Column("report_sha256", sa.Text(), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.CheckConstraint("split IN ('tune','test')", name="split_valid"),
        sa.CheckConstraint("char_length(report_sha256) = 64", name="report_sha256_length"),
    )
    op.create_index("ix_evaluation_runs_created_at", "evaluation_runs", ["created_at"])
    op.execute(
        """
        CREATE TRIGGER evaluation_runs_no_update_delete
        BEFORE UPDATE OR DELETE ON evaluation_runs
        FOR EACH ROW EXECUTE FUNCTION praman_reject_mutation();
        """
    )
    op.execute(
        """
        CREATE TRIGGER evaluation_runs_no_truncate
        BEFORE TRUNCATE ON evaluation_runs
        FOR EACH STATEMENT EXECUTE FUNCTION praman_reject_mutation();
        """
    )
    op.execute("REVOKE UPDATE, DELETE, TRUNCATE ON evaluation_runs FROM PUBLIC;")


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS evaluation_runs_no_truncate ON evaluation_runs;")
    op.execute("DROP TRIGGER IF EXISTS evaluation_runs_no_update_delete ON evaluation_runs;")
    op.drop_index("ix_evaluation_runs_created_at", "evaluation_runs")
    op.drop_table("evaluation_runs")

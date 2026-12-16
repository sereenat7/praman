"""Phase 3: evidence, confidence and infrastructure columns on snapshots.

CLAUDE.md requires evidence and a confidence score on every finding shown to
users. Phase 3 discovery therefore stores, per run:

* ``scan_runs.summary``: counts, skipped sources, tool and confidence-table versions;
* ``asset_snapshots``: T1.3 attribution confidence, internet exposure, the T1.2
  infrastructure profile and the evidence that produced the row;
* ``api_snapshots``: the API's human-readable name, a confidence and evidence.

Snapshot tables stay append-only (no DELETE/TRUNCATE triggers are touched).

Revision ID: 0002_phase3_evidence
Revises: 0001_initial_schema
Create Date: 2026-12-16
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0002_phase3_evidence"
down_revision: str | None = "0001_initial_schema"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _jsonb(name: str) -> sa.Column[object]:
    return sa.Column(
        name, postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")
    )


def upgrade() -> None:
    op.add_column("scan_runs", _jsonb("summary"))

    op.add_column("asset_snapshots", sa.Column("attribution_confidence", sa.Float()))
    op.add_column(
        "asset_snapshots",
        sa.Column("internet_facing", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    op.add_column("asset_snapshots", _jsonb("infra"))
    op.add_column("asset_snapshots", _jsonb("evidence"))
    op.create_check_constraint(
        op.f("ck_asset_snapshots_attribution_confidence_range"),
        "asset_snapshots",
        "attribution_confidence IS NULL OR "
        "(attribution_confidence >= 0.0 AND attribution_confidence <= 1.0)",
    )

    op.add_column("api_snapshots", sa.Column("name", sa.Text()))
    op.add_column("api_snapshots", sa.Column("confidence", sa.Float()))
    op.add_column("api_snapshots", _jsonb("evidence"))
    op.create_check_constraint(
        op.f("ck_api_snapshots_confidence_range"),
        "api_snapshots",
        "confidence IS NULL OR (confidence >= 0.0 AND confidence <= 1.0)",
    )


def downgrade() -> None:
    op.drop_constraint(op.f("ck_api_snapshots_confidence_range"), "api_snapshots", type_="check")
    for column in ("evidence", "confidence", "name"):
        op.drop_column("api_snapshots", column)
    op.drop_constraint(
        op.f("ck_asset_snapshots_attribution_confidence_range"), "asset_snapshots", type_="check"
    )
    for column in ("evidence", "infra", "internet_facing", "attribution_confidence"):
        op.drop_column("asset_snapshots", column)
    op.drop_column("scan_runs", "summary")

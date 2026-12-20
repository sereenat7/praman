"""PostgreSQL models vs. the initial Alembic migration (offline SQL; no database needed)."""

from __future__ import annotations

import io
import re
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy.dialects import postgresql
from sqlalchemy.schema import CreateTable

from db.models import APPEND_ONLY_TABLES, Base

BACKEND = Path(__file__).resolve().parents[2]
EXPECTED_COLUMNS: dict[str, set[str]] = {
    "scan_runs": {
        "id", "target_scope", "mode", "policy_hash", "status", "started_at", "completed_at",
        "summary",
    },
    "asset_snapshots": {
        "id", "run_id", "fqdn", "ip", "asn", "environment", "env_confidence", "env_tier",
        "is_shadow", "attribution_source", "risk_score", "raw_hash",
        "attribution_confidence", "internet_facing", "infra", "evidence",
    },
    "api_snapshots": {
        "id", "run_id", "asset_fqdn", "protocol", "base_path", "version", "auth_type",
        "exposure", "is_documented", "is_shadow", "spec_diff", "name", "confidence", "evidence",
    },
    "tech_detections": {
        "id", "run_id", "asset_fqdn", "category", "product", "version", "confidence",
        "source_layer", "evidence",
    },
    "cve_findings": {
        "id", "run_id", "cve_id", "product", "version", "cvss", "epss", "in_kev", "applicable",
        "ai_verdict", "vex_status", "risk_score",
    },
    "snapshot_diffs": {
        "id", "prev_run_id", "curr_run_id", "entity_type", "change_type", "summary", "created_at",
    },
    "score_records": {
        "id", "run_id", "finding_ref", "kind", "identifier", "asset_name", "status", "tier",
        "exploitation", "automatable", "technical_impact", "mission_well_being",
        "decision_sources", "p_threat", "exposure", "ai_applicability", "p_reach", "cvss_be",
        "b_blast", "expected_risk", "expected_risk_without_ai", "shown_risk", "flags", "targets",
        "attack_path", "in_kev", "epss", "rules_version", "rules_sha256", "bia_version",
        "scored_at",
    },
    "bia_snapshots": {"id", "run_id", "version", "document", "created_at"},
    "vex_events": {"id", "dedup_key", "state", "justification", "actor", "created_at"},
    "finding_status_events": {"id", "dedup_key", "status", "actor", "note", "created_at"},
    "webhook_deliveries": {
        "id", "run_id", "event_type", "target_host", "payload_sha256", "status", "http_status",
        "detail", "created_at",
    },
    "evaluation_runs": {
        "id", "dataset_version", "dataset_sha256", "seed", "split", "rules_version",
        "rules_sha256", "llm_mode", "report", "report_sha256", "created_at",
    },
    "audit_logs": {
        "id", "actor", "role", "action", "resource", "policy_enforced", "details", "created_at",
    },
    "findings": {
        "id", "run_id", "kind", "dedup_key", "asset_name", "component_name",
        "component_version", "component_purl", "identifier", "primary_source",
        "primary_confidence", "sources", "duplicate_count", "evidence", "cvss_base",
        "cvss_vector", "epss", "in_kev", "kev_sources", "vex_state", "vex_accepted_by",
        "vex_accepted_at", "ai_applicability_probability", "ai_justification",
        "fixed_versions", "created_at",
    },
    "remediation_guidance": {
        "id", "finding_id", "recommended_version", "compensating_controls", "generated_by",
        "model_id", "created_at",
    },
    "env_feedback": {
        "id", "asset_fqdn", "environment", "verified_by", "verified_at", "features",
    },
    "environment_classifications": {
        "id", "run_id", "asset_fqdn", "environment", "confidence", "classifier_tier",
        "details", "created_at",
    },
    "threat_leads": {
        "id", "run_id", "dedup_key", "lead_type", "source", "source_ref", "matched_term",
        "observed_at", "collected_at", "confidence", "status", "duplicate_count",
        "evidence_excerpt", "secret_fingerprint", "duplicate_sources", "created_at",
    },
    "threat_lead_status_events": {
        "id", "lead_id", "previous_status", "status", "actor", "note", "created_at",
    },
    "vendor_snapshots": {
        "id", "run_id", "name", "criticality", "aliases", "created_at",
    },
    "vendor_advisories": {
        "id", "run_id", "dedup_key", "advisory_id", "vendor", "vendor_criticality", "title",
        "summary", "source", "source_ref", "published_at", "collected_at", "cve_ids",
        "affected_products", "fixed_versions", "signature_valid", "hash_valid", "status",
        "created_at",
    },
    "vendor_advisory_status_events": {
        "id", "advisory_id", "previous_status", "status", "actor", "note", "created_at",
    },
}  # fmt: skip


@pytest.fixture(scope="module")
def upgrade_sql() -> str:
    cfg = Config(str(BACKEND / "alembic.ini"))
    cfg.set_main_option("sqlalchemy.url", "postgresql+asyncpg://u:p@localhost/praman")
    buffer = io.StringIO()
    cfg.output_buffer = buffer
    command.upgrade(cfg, "head", sql=True)
    return buffer.getvalue()


def test_models_match_architecture_columns() -> None:
    tables = Base.metadata.tables
    assert set(tables) == set(EXPECTED_COLUMNS)
    for name, columns in EXPECTED_COLUMNS.items():
        assert {c.name for c in tables[name].columns} == columns, name


def _migration_tables(sql: str) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for match in re.finditer(r"CREATE TABLE (\w+) \((.*?)\n\);", sql, flags=re.S):
        cols = set()
        for line in match.group(2).splitlines():
            line = line.strip()
            if line and not line.startswith(("CONSTRAINT", "PRIMARY", "FOREIGN", "CHECK")):
                cols.add(line.split()[0])
        out[match.group(1)] = cols
    # Later revisions extend tables with ALTER TABLE ... ADD COLUMN.
    for match in re.finditer(r"ALTER TABLE (\w+) ADD COLUMN (\w+)", sql):
        out.setdefault(match.group(1), set()).add(match.group(2))
    return out


def test_migration_creates_same_tables_and_columns(upgrade_sql: str) -> None:
    tables = _migration_tables(upgrade_sql)
    tables.pop("alembic_version")
    assert tables == EXPECTED_COLUMNS


def test_migration_constraint_names_match_models(upgrade_sql: str) -> None:
    dialect = postgresql.dialect()  # type: ignore[no-untyped-call]
    for table in Base.metadata.sorted_tables:
        ddl = str(CreateTable(table).compile(dialect=dialect))
        for name in re.findall(r"CONSTRAINT (\w+)", ddl):
            assert name in upgrade_sql, f"{table.name}: {name}"


def test_migration_creates_enums(upgrade_sql: str) -> None:
    assert "CREATE TYPE scan_mode AS ENUM ('A', 'B')" in upgrade_sql
    assert "CREATE TYPE api_protocol AS ENUM ('REST', 'SOAP', 'GraphQL')" in upgrade_sql
    assert "CREATE TYPE change_type AS ENUM ('ADDED', 'REMOVED', 'MODIFIED')" in upgrade_sql


def test_audit_logs_is_append_only(upgrade_sql: str) -> None:
    assert re.search(
        r"BEFORE UPDATE OR DELETE ON audit_logs\s+FOR EACH ROW EXECUTE FUNCTION "
        r"praman_reject_mutation",
        upgrade_sql,
    )
    assert "BEFORE TRUNCATE ON audit_logs" in upgrade_sql
    assert "REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs FROM PUBLIC" in upgrade_sql


@pytest.mark.parametrize("table", APPEND_ONLY_TABLES)
def test_snapshot_history_cannot_be_deleted(upgrade_sql: str, table: str) -> None:
    assert re.search(rf"BEFORE (UPDATE OR )?DELETE ON {table}\b", upgrade_sql), table
    assert f"BEFORE TRUNCATE ON {table}" in upgrade_sql


def test_downgrade_sql_reverses_everything() -> None:
    cfg = Config(str(BACKEND / "alembic.ini"))
    cfg.set_main_option("sqlalchemy.url", "postgresql+asyncpg://u:p@localhost/praman")
    buffer = io.StringIO()
    cfg.output_buffer = buffer
    command.downgrade(cfg, "head:base", sql=True)
    sql = buffer.getvalue()
    for table in EXPECTED_COLUMNS:
        assert f"DROP TABLE {table}" in sql
    for enum in ("scan_mode", "api_protocol", "change_type"):
        assert f"DROP TYPE {enum}" in sql


def test_phase3_columns_carry_range_checks(upgrade_sql: str) -> None:
    assert "ck_asset_snapshots_attribution_confidence_range" in upgrade_sql
    assert "ck_api_snapshots_confidence_range" in upgrade_sql
    assert "ALTER TABLE scan_runs ADD COLUMN summary JSONB" in upgrade_sql

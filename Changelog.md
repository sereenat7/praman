# Changelog

All notable changes, completed phases, architectural updates, and items awaiting colleague environment verification are documented here.
Organized by sequential build phases (no calendar dates or timeframes).

## [Unreleased]

### Architecture & Documentation Baseline
- **Added:** Complete specification set (`CLAUDE.md`, `docs/prd.md`, `docs/architecture.md`, `docs/phases.md`, `docs/testing-and-verification.md`).
- **Locked In:** 6-layer Dual-Mode architecture with unified `TARGET_POLICY` (`au.bank.in` passive-only in both Mode A and Mode B), Temporal orchestration, BBOT `-rf passive`, T2.2 (`Semgrep` + `mitmproxy2swagger` + `openapi-diff` + Pixie/Hubble), T3.1 (`wappalyzergo`/`retire.js` + `syft`/`cdxgen` + `coroot`/`osquery` + `cloudlist`), 3-tier Hybrid Environment Classifier (Snorkel -> GLiClass/SetFit -> Private-VPC LLM), OWASP Dependency-Track v5.1+, Neo4j + PostgreSQL, and Next.js + Sigma.js WebGL UI.

### Phase 1: Repository Foundation, `TARGET_POLICY` Gate & Core Infra
- **Added `infra/target_policy.yml`:** Deny-by-default scopes. `au.bank.in` is passive-only with tools `bbot` + `urlscan` only. `labbank.local` (+ sim CIDR `172.29.0.0/16`) allows `bbot` + `nuclei` and is always authorized. Also holds the BBOT allow/deny lists for passive modules, flags, presets and config prefixes.
- **Added `backend/workers/policy_gate.py`:** Pydantic-validated policy loader with a SHA-256 policy hash (recorded on `scan_runs.policy_hash`). Includes a structured `BbotInvocation` argv builder and a strict BBOT argv parser that rejects unknown options. Checks:
  - BBOT: passive-only scopes require `-rf passive`. Non-allow-listed modules, active flags and presets, `--allow-deadly`, config files and spider/scope/nuclei config overrides are all rejected. Mixed-target runs get the strictest rules, and `-w` whitelist entries must also fall inside the policy.
  - Nuclei: blocked on passive scopes, outside authorized windows, and on every target when `PASSIVE_ONLY=true`.
  - URLScan.io: search is allowed; submit, which triggers an active crawl, is blocked on passive scopes.
  - Every allow or deny decision is written to `audit_logs` through the `AuditSink` protocol.
- **Hard invariant (code-level):** A policy file that makes `au.bank.in` (or a parent domain covering it) non-passive, or allows Nuclei on it, fails to load.
- **`PASSIVE_ONLY` semantics:** Global kill-switch, default `true` (fail-safe). It forces every scope to passive. Set `PASSIVE_ONLY=false` only on lab workers that need Nuclei or active modules on `labbank.local`. `au.bank.in` stays passive either way.
- **Added `backend/db/models.py` + Alembic `0001_initial_schema`:** All 7 tables from `docs/architecture.md` §3, with range CHECKs (confidence 0-1, tech confidence 0.40-1.00, risk 0-100, CVSS 0-10) and PG enums.
  - `audit_logs` is append-only, enforced by a trigger that blocks UPDATE/DELETE/TRUNCATE plus `REVOKE ... FROM PUBLIC`.
  - Snapshot tables reject DELETE/TRUNCATE.
  - `audit_logs` gains a `details JSONB` column (beyond the architecture's column list) to store the violation code, tool and policy hash.
- **Added `backend/db/neo4j_repo.py`:** Uniqueness constraints for all 8 node labels plus lookup indexes. Parameterized MERGE writers for all 7 relationship types, stamped with `first_seen_run`/`last_seen_run`. `python -m db.bootstrap_graph` applies the schema.
- **Added `backend/db/audit.py` (`PostgresAuditSink`) and `backend/db/session.py`.**
- **Added `backend/app/config.py`:** Every env var from architecture §2. `LLM_BASE_URL` rejects public LLM SaaS hosts (OpenAI, Anthropic, Google, OpenRouter, etc.).
- **Added `infra/docker-compose.yml`:**
  - PostgreSQL 16.16 hosts the `easm`, `temporal` and `dtrack` databases.
  - Neo4j 5.26 Community.
  - Temporal auto-setup 1.29.7 + UI 2.60.1.
  - Dependency-Track v5 (Hyades API server/frontend 5.6.0, Hyades services 0.6.0-native, Redpanda v24.2.17 + topic init + secret init). OSS Index is disabled so component coordinates are not sent to an extra external SaaS.
- **Added** `infra/postgres/init-databases.sh`, `infra/dtrack/create-topics.sh` (upstream Hyades v0.6.0, Apache-2.0), `infra/bbot_secrets.example.yml`, `infra/.env.example`, `.gitignore`.
- **Tooling:** `backend/pyproject.toml` (uv, Python 3.12, ruff, mypy strict, pytest-asyncio) with a committed `uv.lock`.

#### Phase 1 local verification (passed on developer machine, no Docker daemon)
- `ruff check .` and `ruff format --check .`: clean
- `mypy app workers adapters db tests` (strict): clean, 28 files
- `pytest tests/unit`: **135 passed**. Coverage:
  - Policy gate positive and negative cases, schema invariants and audit trail.
  - Model and migration parity, checked via Alembic offline SQL.
  - Append-only triggers and the Neo4j query set.
  - Settings and the LLM egress guard.
- `docker compose -f infra/docker-compose.yml config`: valid (static only)

### Phase Status Tracker
- **Phase 1 (Foundation & Policy Gate):** Code complete; static checks + 135 unit tests pass locally; live infra boot pending colleague verification
- **Phase 2 (Dual-Mode Adapters & Sim):** Pending implementation
- **Phase 3 (L1 Discovery & L2 Tech/API):** Pending implementation
- **Phase 4 (Hybrid Env Classifier & L3 Vuln/AI):** Pending implementation
- **Phase 5 (L4 Graph Paths, Risk & Diffs):** Pending implementation
- **Phase 6 (L5 FastAPI, Next.js + Sigma.js & Hardening):** Pending implementation

### Pending Colleague Environment Verification
#### Phase 1: blocked locally because the Docker daemon is not running and Neo4j/Temporal are not installed natively
Run from the repo root on a machine with Docker:
1. `cp infra/.env.example infra/.env && docker compose -f infra/docker-compose.yml up -d`. Expected: every long-running service is `healthy`/`running`, and `redpanda-init`, `dtrack-secret-init` and `dtrack-initializer` exit 0. Check with `docker compose -f infra/docker-compose.yml ps -a`.
2. Confirm the Temporal healthcheck command works in `temporalio/auto-setup:1.29.7` (`temporal operator cluster health`). If the image lacks the `temporal` CLI, the container shows `unhealthy` and `temporal-ui` will not start.
3. Confirm Hyades 5.6.0 boots against the shared Postgres (`docker compose logs dtrack-apiserver`), and that `curl http://127.0.0.1:8081/api/version` returns version `5.6.x`.
4. `cd backend && uv sync --all-extras && alembic upgrade head`. Expected: migrates cleanly against `easm`.
5. `cd backend && python -m db.bootstrap_graph`. Expected: Neo4j constraints and indexes are created. It is idempotent, so a second run must also succeed.
6. `cd backend && pytest tests/integration -v` (point `PRAMAN_IT_POSTGRES_DSN` at a disposable DB, since it downgrades and re-upgrades). Expected: 6 passed. Covers the migration round-trip, `audit_logs` UPDATE/DELETE/TRUNCATE rejection, `scan_runs` policy-hash CHECK and DELETE rejection, Neo4j schema idempotency and upsert, Temporal health, and the Dependency-Track version.
7. On the BBOT runner image (Phase 3), run `bbot -l -rf passive` and reconcile the output with `bbot.passive_module_allowlist` in `infra/target_policy.yml`. The allowlist must contain only modules that BBOT itself flags `passive`.

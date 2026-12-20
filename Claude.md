# CLAUDE.md

## Project Summary
**AI-Powered External Attack Surface, Vulnerability & Third-Party Supply Chain Intelligence Platform (UC4)**.
Dual-mode banking platform operating on a unified `TARGET_POLICY`:
- **Mode A (Public + Simulated Internal):** Runs 100% passive discovery on `au.bank.in` while simulating private internal feeds (CMDB, Gateway specs, WAF/eBPF telemetry, CI/CD SBOMs, SSO) via Docker (`labbank.local`).
- **Mode B (Full Banking Mode):** Swaps only adapter environment variables to connect live bank CMDB, API Gateways, eBPF/WAF logs, CI/CD SBOMs, and Enterprise SSO with zero code changes.

## Locked-In Tech Stack (DO NOT SWAP)
- **L0 Orchestration & Policy:** Temporal (`temporalio` Python SDK)
- **L1 External Passive:** BBOT (`-rf passive --no-deps`, 69 modules) + URLScan.io API
- **L1/L2 Internal/Cloud Adapters:** Anchore Syft, cdxgen, Coroot (`coroot-node-agent` eBPF), osquery, ProjectDiscovery `cloudlist`, Pixie / Cilium Hubble, `mitmproxy2swagger`
- **L2 Extraction & API/Tech:** Offline `wappalyzergo`, `retire.js`, Semgrep, `php-soap/wsdl-reader`, OpenAPI/GraphQL SDL parsers, `openapi-diff`
- **L2 Hybrid Environment Classifier:** Snorkel Labeling Functions -> GLiClass (cold-start) -> SetFit (fine-tuned) -> Private-VPC LLM fallback (OpenAI-compatible `LLM_BASE_URL`)
- **L3 Vulnerability & Triage:** OWASP Dependency-Track v5.1+ (NVD, OSV, GHSA, CISA/ENISA KEV, FIRST EPSS, VEX, SPDX license policies) + Aqua Trivy (distro backport-aware advisories, IaC/container misconfig) + OSSF malicious-packages (OSV) + DataDog GuardDog (optional) + Private-VPC LLM CVE Applicability Judge + Nuclei (strictly `labbank.local` / authorized window only)
- **L1/L3 Threat & Third-Party Intel:** OpenCTI (STIX 2.1/TAXII 2.1) + RansomLook / Ransomware.live public APIs + TruffleHog (`--no-verification` only) + `gocsaf/csaf` (CSAF 2.0/2.1) + vendor RSS/status-page collectors
- **Risk Model:** CISA SSVC tree (Act/Attend/Track\*/Track) + Probabilistic Expected Risk (`docs/Risk Scoring.md` v0.3); no heuristic weighted sums
- **L4 Storage & Graph:** Neo4j (attack paths & supply chain) + PostgreSQL (immutable snapshots, structural diffs, evidence/confidence ledger, RBI audit trail)
- **L5 Backend & UI:** FastAPI (Python 3.12) + Next.js (TypeScript, App Router, Tailwind CSS) + Sigma.js (WebGL + Graphology) + OIDC/SAML RBAC + SIEM/Jira/ServiceNow webhooks

## Build, Lint & Test Commands
### Backend & Workers (Python 3.12)
- Install deps: `cd backend && uv sync --all-extras`
- Lint & format: `cd backend && ruff check . && ruff format --check .`
- Type check: `cd backend && mypy app workers adapters`
- Unit tests (no infra required): `cd backend && pytest tests/unit -v`
- Integration tests (requires Docker infra): `cd backend && pytest tests/integration -v`
- DB migrations: `cd backend && alembic upgrade head`

### Frontend (Next.js / TypeScript)
- Install deps: `cd frontend && pnpm install`
- Lint & type check: `cd frontend && pnpm lint && pnpm tsc --noEmit`
- Build: `cd frontend && pnpm build`
- Unit tests: `cd frontend && pnpm test`
- E2E tests (requires full stack): `cd frontend && pnpm playwright test`

### Infrastructure & Simulation
- Start core infra (Postgres, Neo4j, Temporal, Dependency-Track): `docker compose -f infra/docker-compose.yml up -d`
- Start Mode A simulation (`labbank.local`): `docker compose -f infra/docker-compose.yml -f sim/docker-compose.sim.yml up -d`

## Directory Structure
- `backend/app/` — FastAPI app, REST routes, RBAC middleware, Pydantic schemas, risk scorer
- `backend/workers/` — Temporal workflows, activities, `TARGET_POLICY` gate, BBOT/Dependency-Track/AI runners
- `backend/adapters/` — Dual-mode adapter interfaces + Mode A (Sim) & Mode B (Live) implementations
- `backend/ml/` — Snorkel LFs, GLiClass/SetFit classifier, Private-VPC LLM client & CVE/path prompts
- `backend/db/` — PostgreSQL SQLAlchemy models, Alembic migrations, Neo4j Cypher repositories
- `backend/tests/` — `unit/` (mocked infra) and `integration/` (live Docker services)
- `frontend/` — Next.js App Router, Sigma.js WebGL graph, 6 inventory views, Executive Overview
- `sim/` — Dockerized `labbank.local` services, mock CMDB CSV, OpenAPI/WSDL/GraphQL specs, synthetic WAF logs, sample SBOMs
- `infra/` — `docker-compose.yml`, `target_policy.yml`, BBOT config/secrets template, OIDC mock config
- `docs/` — Deep specifications (`@docs/prd.md`, `@docs/architecture.md`, `@docs/phases.md`, `@docs/testing-and-verification.md`)

## Coding Standards & Hard Nevers
1. **NEVER** run active probes, crawls, fuzzing, or port scans (`nuclei`, `spider`, `paramminer`, `ffuf`) against `au.bank.in`. The `TARGET_POLICY` gate must hard-fail any non-passive module if `PASSIVE_ONLY=true`.
2. **NEVER** send bank data, banners, specs, or CVEs to external public LLM APIs; all LLM calls must route to `LLM_BASE_URL` inside the private VPC.
3. **NEVER** expose raw internal DB IDs (`uuid`, `elementId`) in user-facing UI/exports; always surface human-readable asset/API names, evidence, and confidence scores (`0.00–1.00`).
4. **NEVER** use `APScheduler` or `Cytoscape.js`; Temporal and Sigma.js (WebGL) are locked in.
5. **NEVER** leave `TODO`, `TBD`, or placeholder stubs in production code.
6. **NEVER** authenticate with, test, or verify leaked credentials, store raw secret values, or access criminal systems/leak sites directly. Every threat or leak match is `LEAD_UNCORROBORATED` (source, timestamp, confidence) and never feeds risk scoring until an analyst corroborates it.
7. **NEVER** let the LLM suppress a finding or change an SSVC tier; only a human-accepted VEX statement suppresses.

## Strict Environment-Constraint Protocol
If any required tool, service, or runtime (e.g., Docker, PostgreSQL, Neo4j, Temporal, Dependency-Track, eBPF/Pixie/Coroot, or local LLM runtime) is missing or unavailable on the local machine:
1. **NEVER** alter, downgrade, or replace the agreed-upon architecture, tech stack, or product design to work around local environment limitations (e.g., do not swap PostgreSQL for SQLite, Neo4j for NetworkX, or Temporal for cron/APScheduler).
2. **Notify the developer clearly** in your output which exact tool/service is missing locally.
3. **Continue writing complete, accurate, production code** for the locked-in stack anyway, verifying syntax, types (`mypy`, `tsc`), linting (`ruff`, `eslint`), and mocked unit tests (`pytest tests/unit`, `pnpm test`).
4. **Mark runtime/integration execution** as pending verification by a developer colleague who has the full environment configured, and log it in `CHANGELOG.md`.

## Deep Documentation
Docs describe capabilities, contracts, acceptance criteria and boundaries; module and file names are chosen during implementation to fit the codebase and recorded in `Changelog.md`.
- Product Requirements, Guardrails & Acceptance Criteria: `docs/Prd.md`
- System Architecture, Schemas & API Contracts: `docs/Architecture.md`
- Phase-by-Phase Execution Plan (with roadmap Workstream A–H map): `docs/Phases.md`
- Testing & Verification Strategy: `docs/Testing And Verification.md`
- Risk Scoring (SSVC CISA + Expected Risk): `docs/Risk Scoring.md`
- Evaluation Harness (baseline vs. platform): `docs/Evaluation.md`
- Phase 3 discovery details: `docs/Discovery And Intelligence.md`; UI system: `docs/Design.md`; decisions: `docs/adr/`

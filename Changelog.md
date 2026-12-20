# Changelog

All notable changes, completed phases, architectural updates, and items awaiting colleague environment verification are documented here.
Organized by sequential build phases (no calendar dates or timeframes).

## [Unreleased]

### Environment Verification — 2026-12-20
- **Verified locally:** backend unit suite `559 passed`; strict backend lint, formatting and mypy checks pass; frontend ESLint, TypeScript and production Next.js build pass; deterministic evaluation report generation succeeds.
- **Blocked locally:** Docker is unavailable in the current environment, so Docker Compose, live Postgres/Neo4j/Temporal/Dependency-Track services, the Mode A discovery run, live integration tests, Playwright E2E tests and end-to-end API/UI verification remain pending a colleague environment with Docker.
- **Frontend tooling:** Corepack supplies `pnpm 10.18.3`; the frontend package now declares that package-manager version.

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

### Phase 2: Dual-Mode Adapter Contracts & Mode A Simulation Stack
- **Added `backend/adapters/base.py` (the contract):**
  - Six feeds: asset inventory, API specs, traffic telemetry, SBOMs, cloud inventory, identity provider.
  - Frozen Pydantic DTOs (`AssetRecord`, `RawApiSpec`, `TrafficEvent`, `SbomDocument`, `CloudResource`, `IdentityProviderConfig`). Each carries a `Provenance` (adapter, sim/live, source, `fetched_at`, confidence 0-1).
  - `contract_view()` defines what must match across modes. It excludes provenance and transport-specific fields such as CMDB IDs and re-exported BOM bytes.
  - `SourceUri` rejects credentials embedded in a URI.
  - `AdapterError` uses typed codes; `UNAVAILABLE` and `UPSTREAM_ERROR` are retryable by Temporal in Phase 3.
- **Added `backend/adapters/normalize.py`:** one parser per upstream format (CMDB row, specs + `specs_index.yaml`, WAF NDJSON, CycloneDX, cloudlist JSON-lines, OIDC discovery). Mode A and Mode B call the same function for the same format, which is what makes their output identical.
  - API specs stay raw (bytes + sha256). Full parsing is left to the Phase 3 locked-in parsers.
  - OpenAPI/WSDL metadata can also be derived from the document itself. WSDL is parsed with `defusedxml`.
- **Added `backend/adapters/mode_a_sim.py`:** 6 adapters (`sim_csv`, `sim_dir`, `sim_waf`, `sim_sbom`, `sim_cloud`, `oidc_mock`). They refuse any path outside `<SIM_ROOT>/sim`.
- **Added `backend/adapters/mode_b_live.py`:** 11 adapters.
  - HTTPS APIs: `servicenow` (Table API), `netbox` (IPAM), `kong` (Admin API `/files`), `apigee` (API hub), `waf_stream` (HTTPS NDJSON), `cicd_webhook` (Dependency-Track BOM export), `oidc_enterprise`.
  - CLI-based: `git` (shallow clone), `pixie` (`px run`), `hubble` (`hubble observe`), `cloudlist`.
  - HTTPS is mandatory; secrets come only from `SecretStr` env vars.
  - The git token is passed through `GIT_CONFIG_*` env, never in argv. CLIs run without a shell, with a minimal environment and argument validation (blocks option injection such as `ref=--upload-pack=...`).
  - Pagination links are restricted to the same origin.
  - Field names can be remapped per bank with `?map.<field>=<upstream>` (ServiceNow, NetBox, WAF stream).
- **Added `backend/adapters/registry.py`:** resolves each `*_SOURCE` independently, so any mix of Mode A and Mode B works (PRD edge case 5). `AdapterSet.effective_mode` is `A`, `B` or `hybrid`, and `health()` reports every feed without raising.
- **Added `backend/adapters/http.py`:** maps HTTP statuses to error codes (401/403 → `UNAUTHORIZED`, 404 → `NOT_FOUND`, 429/5xx/transport → `UNAVAILABLE`). Response bodies are never echoed into errors.
- **Settings (`app/config.py`):**
  - New: `SIM_ROOT`, `ADAPTER_HTTP_TIMEOUT_SECONDS`, `ADAPTER_COMMAND_TIMEOUT_SECONDS`, `ADAPTER_CA_BUNDLE` (bank-internal CA).
  - New secrets: `SERVICENOW_TOKEN`, `NETBOX_TOKEN`, `KONG_ADMIN_TOKEN`, `APIGEE_ACCESS_TOKEN`, `GIT_SPECS_TOKEN`, `WAF_STREAM_TOKEN`, `DTRACK_API_KEY`, `PX_API_KEY`.
  - Changed default: `AUTH_SSO_INTEGRATION` is now `oidc_mock://http://mock-oidc:8080/labbank`, adding the mock server's issuer path.
- **New dependencies:** `httpx`, `defusedxml`, and `fastapi` (the locked-in L5 framework, used now by the sim services).
- **Added `sim/` dataset:**
  - `data/cmdb_assets.csv`: 10 CIs. Only the public apex `au.bank.in` and `www.au.bank.in` appear for the bank; no other bank subdomains are invented.
  - `data/cloudlist.json`: AWS/GCP/Azure records, including one cloud asset missing from the CMDB.
  - Specs: 2 OpenAPI, 1 WSDL with a WS-Security policy, 1 GraphQL SDL, plus `specs_index.yaml`.
  - `sboms/*.cdx.json`: 4 CycloneDX 1.6 BOMs with real vulnerable versions, including the KEV-listed Log4Shell and Spring4Shell components.
  - `logs/waf_access.jsonl`: 400 events from the seeded generator `scripts/generate_waf_logs.py` (`--check` verifies it). Contains **exactly 2 shadow APIs**: `POST /payments/v2/internal/refund-override` and `GET /payments/v2/debug/ledger/{id}`.
- **Added sim services:**
  - `sim/services/labbank` serves the documented routes plus the 2 shadow routes, with tech-signal response headers, and runs as 6 containers.
  - `sim/services/webhook_sink` is the SIEM/Jira/ServiceNow receiver behind `SIEM_WEBHOOK_URL`.
  - `sim/oidc/config.json` configures mock-oauth2-server 8.1.0 with `admin`/`analyst`/`auditor` role claims.
- **Added `sim/docker-compose.sim.yml`:** `labbank-sim` network 172.29.0.0/16 (matches the `labbank-simulation` scope), static IPs matching the CMDB, `mock-oidc` and `sim-webhook` also attached to `praman-core`.
- **Design note:** the labbank containers serve plain HTTP on port 80, while the OpenAPI `servers` entries say `https://`. Phase 4 lab scanning targets `http://`. TLS termination for the lab can be added with the Phase 8 hardening.

#### Phase 2 local verification (passed on developer machine, no Docker daemon)
- `ruff check` / `ruff format --check` on `backend/` and `sim/`: clean
- `mypy` (strict): clean on 40 backend files plus the 3 sim Python modules
- `pytest tests/unit`: **247 passed**, 0 skipped (112 new):
  - Each of the 11 Mode B adapters, fed the sim dataset re-encoded in its upstream format, yields the same contract DTOs as Mode A.
  - Partial migration (Kong for specs, sim for the rest) leaves downstream output unchanged.
  - Exactly 2 shadow APIs, checked by a reference implementation of the shadow rule.
  - The spec index agrees with the documents.
  - CMDB, compose and `TARGET_POLICY` are consistent.
  - Negative paths: credentials in URIs, plain HTTP, missing secrets, path traversal, git and CLI argument injection, cross-origin pagination.
  - The sim services run in-process.
- `python sim/scripts/generate_waf_logs.py --check`: committed log is up to date
- `docker compose -f infra/docker-compose.yml -f sim/docker-compose.sim.yml config`: valid (static only)

### Live Docker Verification (developer machine, Docker Desktop 29.10.1, arm64, 6 GB)
- **Fixed during live testing:**
  - `infra/postgres/init-databases.sh` now creates the `temporal` database. `temporalio/auto-setup` skips creating `DBNAME` when it equals `POSTGRES_USER`, so Temporal crash-looped with `database "temporal" does not exist`.
  - The Compose project was renamed from `praman` to `praman-uc4`. Another, unrelated `praman` Compose project on the same host shared the name, so the stacks could treat each other's containers as orphans.
- **Environment note:** the repo must not live in an iCloud-synced folder (Desktop/Documents with "Optimize Mac Storage"). iCloud evicts file contents (`dataless`), and Docker bind mounts then read 0 bytes or fail with I/O errors. The working copy moved to `~/Projects/praman`.
- **Phase 1 checks 1-6: PASSED.**
  - Full core stack up; all init jobs exited 0; Postgres, Neo4j, Temporal, Redpanda and the Dependency-Track API server are healthy.
  - `temporal operator cluster health` healthcheck works in auto-setup 1.29.7.
  - Hyades 5.6.0 runs on the shared PostgreSQL 16.16; `/api/version` returns 5.6.0.
  - `alembic upgrade head` succeeds; `python -m db.bootstrap_graph` succeeds twice (idempotent).
  - `pytest tests/integration`: **6 passed**.
  - Postgres was published on host port 5433 (`POSTGRES_HOST_PORT`) because a native PostgreSQL holds 5432.
- **Phase 2 Mode A checks 1-5: PASSED.**
  - All 6 labbank containers and `sim-webhook` healthy; the port-80 sysctl is accepted.
  - Shadow routes `GET /payments/v2/debug/ledger/{id}` and `POST /payments/v2/internal/refund-override` return 200; netbanking without a token returns 401; `?wsdl` returns 200; GraphQL by static IP 172.29.0.13 returns 200.
  - mock-oidc issues JWTs with `roles: ["analyst"]` and `aud: praman`.
  - The webhook sink records and echoes payloads.
  - All 6 Mode A adapters report healthy via `adapter_runtime`, including a live OIDC discovery fetch.
- **Note for Phase 8 (API RBAC):** mock-oauth2-server derives `issuer` from the request Host (`http://127.0.0.1:8090/labbank` from the host, `http://mock-oidc:8080/labbank` inside Docker). JWT issuer validation must use the URL the token was obtained through.

### Risk Scoring Specification v0.2 (proposed, awaiting risk-committee sign-off)
- **Added `docs/Risk Scoring.md` (v0.2):** Composite score built only from published methods:
  - Exploitation probability `p = max(EPSS, KEV, LEV)` (NIST CSWP 41).
  - Attack-graph Bayesian-network reachability with AND/OR conditional probabilities (Frigault, Wang, Singhal & Jajodia 2008).
  - SSVC Deployer tree for the action category (CISA / CMU SEI).
  - The category sets the `Design.md` band and the path probability sets the position within it.
  - Worst-case defaults for missing data (SSVC, CVSS v4.0).
  - CVSS v3.1 Appendix A Roundup at integer precision.
  - Every constant tagged STANDARD / MEASURED / BANK / JUDGEMENT.
  - v0.1's judgement-based weights and floors are removed.
- **Added `docs/Risk Scoring Research.md`:** ECC deep-research report with verified equations, tables and citations (FIRST CVSS v3.1/v4.0, NIST CSWP 41, EPSS v3, Frigault et al. 2008, CERT/CC SSVC, CISA SSVC guide, Allodi & Massacci 2014), plus gaps and caveats.
- **Added `docs/adr/0001-composite-risk-score.md`:** Decision record with alternatives considered and open questions for the committee (a financial-harm dimension in Human Impact; whether Public PoC counts as Active for internet-facing prod).
- **Linked** from `docs/Prd.md` T5.1 and `docs/Testing And Verification.md`.
- **Pending:**
  - Score-record schema migration for the score inputs and attack path (now Phase 6, per v0.3).
  - A versioned rules file.
  - Bayesian-network inference over Neo4j.
  - The bank's BIA (Mission and Safety impact per asset).
  - Calibration of τ and the other judgement constants (coverage/efficiency backtest).

### Phase 3: L1 Passive Discovery & L2 Tech/API Intelligence
- **Design and decisions:** [`docs/Discovery And Intelligence.md`](docs/Discovery%20And%20Intelligence.md) (pipeline, AC-1 enforcement points, confidence tables tagged STANDARD/MEASURED/JUDGEMENT) and [`docs/adr/0002-passive-fingerprinting-from-archives.md`](docs/adr/0002-passive-fingerprinting-from-archives.md).
- **Added `backend/intel/`** (pure parsers and decision logic):
  - `bbot.py`: gated passive invocation builder, secrets → `-c` overrides (allow-listed modules and credential fields only, redacted in logs), and an NDJSON event parser.
  - `archives.py`: urlscan.io search, stored scans and DOM/script bodies, plus Wayback CDX/raw captures. It can only reach `urlscan.io` / `web.archive.org` and never follows redirects. Also the lab-only `lab_fetch`.
  - `infra.py`: CDN/WAF/cloud from CNAME suffixes, ASN organisations, response headers and cloudlist; SPF, DMARC (+ policy), BIMI, TLS-RPT, MTA-STS, CAA and MX; per-IP ASN by longest prefix.
  - `attribution.py`: shadow assets by noisy-OR over 8 signal kinds (strongest per kind). Threshold 0.60, so a lone affiliate link is a candidate only. DOM similarity uses shingles.
  - `fingerprint.py`: versioned headers, wappalyzergo, retire.js (advisories kept as `vulnerable_hint`), SBOM, syft/cdxgen, osquery, Coroot, cloudlist, edge signatures and passive CPEs/banners; merged per (host, product, version).
  - `confidence.py`: the deterministic T3.1 table (0.40–1.00) with staleness penalty, attribution weights and shadow-API confidences, versioned by `CONFIDENCE_TABLE_VERSION`.
  - `api_inventory.py`: OpenAPI, WSDL (wsdl-reader) and GraphQL SDL operations; traffic templating and aggregation; HAR + seeded mitmproxy2swagger; openapi-diff and Semgrep parsers; the shadow-API rule; inventory rows.
  - `persistence.py`: snapshot rows and Neo4j writes, with evidence and confidence on every row.
  - `runtime_sources.py`: dual-mode osquery and Coroot readers.
  - `tools.py`: CLI runner helpers.
  - `semgrep/routes.yml`: route rules for FastAPI/Flask, Express and Spring.
- **Added `backend/workers/`:**
  - `workflows.py` (`DiscoveryWorkflow`): policy violation → `BLOCKED_BY_POLICY`; failed analysis step → `PARTIAL`, other steps continue.
  - `activities_discovery.py`, `activities_tech.py`, `activities_api.py`.
  - `discovery_runtime.py`: dependencies, the artifact store (run ids validated as UUIDs), heartbeats and error mapping.
  - `discovery_types.py`.
  - `worker.py`, `start_scan.py` (`--lab`, or `--domain … --confirm`) and `bbot_reconcile.py`.
- **Policy:** a new `http_fetch` tool (praman fetching a page itself), allowed on `labbank.local` only. It's refused on passive-only scopes and under `PASSIVE_ONLY=true`, and a policy that allows it on `au.bank.in` fails to load.
- **Migration `0002_phase3_evidence`:**
  - `scan_runs.summary`;
  - `asset_snapshots.attribution_confidence` / `internet_facing` / `infra` / `evidence`;
  - `api_snapshots.name` / `confidence` / `evidence`;
  - range CHECKs on the new confidence columns.
- **Neo4j:** `set_asset_edge` stores CDN, WAF, cloud, DNS security and TLS on `:Asset`.
- **Scanner image** `infra/scanner/Dockerfile` (`praman/scanner:0.3.0`). Pinned: BBOT 3.1.0, semgrep 1.189.0, mitmproxy2swagger 0.15.0, retire.js 6.1.2, cdxgen 12.9.3, wappalyzergo v0.3.14 (`tools/wappalyzer-cli`), cloudlist v1.5.1, syft v1.57.2, openapi-diff 2.1.7 (SHA-1 verified jar), php-soap/wsdl-reader 0.35.0 (`tools/wsdl-cli`, local-files-only loader).
  - Base image is PHP 8.4, because wsdl-reader 0.35 requires PHP ≥ 8.4 and Debian bookworm only has 8.2. Python 3.12 is added via `uv`.
  - BBOT 3.1.0 was checked to still accept every option praman generates. Its new options are denied by default by the gate's parser.
- **Compose:** a `praman-worker` service (profile `worker`) on `praman-core` + `labbank-sim`.
- **Makefile:** `scanner-build`, `worker-up`, `worker-logs`, `discover-lab`, `bbot-reconcile`.
- **Mode A fixtures:** `sim/data/osquery_results.log` and `sim/data/coroot_applications.json`.
- **New settings:** `URLSCAN_API_KEY`, `BBOT_SECRETS_PATH`, `DISCOVERY_ARTIFACT_DIR`, `HOST_INVENTORY_SOURCE`, `RUNTIME_SERVICE_MAP_SOURCE`, `CODE_ROUTE_SOURCES`, `SBOM_GENERATION_TARGETS`, `MAX_CAPTURE_HOSTS`, `SCANNER_TOOL_TIMEOUT_SECONDS`, `COROOT_API_KEY`.

#### Phase 3 local verification (developer machine; Docker daemon not running at the time)
- `ruff check` + `ruff format --check`: clean. `mypy --strict` (app, workers, adapters, db, intel, tests): clean.
- `pytest tests/unit`: **366 passed**. This includes:
  - **AC-3** (exactly 2 shadow APIs) at three levels: classifier, full activity pipeline with emulated CLIs, and both together;
  - the policy tests for `http_fetch`;
  - the archive-client host guard;
  - the workflow tests in Temporal's time-skipping test server.

### AU Bank Roadmap Delta: Documentation (Workstreams A–H + Guardrails)
- **Docs made outcome-driven:** `docs/Phases.md` no longer lists files to create. Each phase now states capabilities, contracts, acceptance criteria and tests, under shared architectural boundaries. Phases 4–8 absorb Workstreams A–H (map at the end of `Phases.md`).
- **`docs/Prd.md`:**
  - New requirements: T1.4 passive misconfigurations, T3.4 Trivy backports/IaC, T4.3 malicious packages and licenses, T4.4 vendor advisories, T5.3 dedup and remediation, T6.4 roadmap views, T7 threat intel and lawful leak monitoring, T8 evaluation harness.
  - T5.1 replaced with SSVC + Expected Risk.
  - Guardrails G1–G7, new edge cases, and AC-7 to AC-13.
- **`docs/Risk Scoring.md` v0.3 + `docs/adr/0003-ssvc-cisa-and-expected-risk.md`:**
  - The CISA SSVC tree (CERT/CC `cisa_coordinator_2_0_3`, all 36 cells, checked against the CERT/CC CSV) and `R = 100 × P_threat × P_reach × (CVSS-BE/10) × B_blast`.
  - Exact `NUMERIC` storage; display as rounded integer plus raw value.
  - The LLM factor never changes the tier and is flagged.
  - Leads never score.
  - ADR 0001 (v0.2, never implemented) is marked superseded. No code or schema existed for it, so nothing built breaks.
- **`docs/Architecture.md`:**
  - New feeds (BIA, vendor register, threat intel, ransomware claims, code leaks, malicious packages, vendor advisories, Trivy, GuardDog, risk rules).
  - Additive PostgreSQL contract: findings, score records, remediation, leads, vendors, advisories, status events, evaluation runs.
  - Deterministic dedup contract: canonical keys, tie-break order, `ON CONFLICT` merge, `duplicate_rate`. Snapshot tables stay non-deletable.
  - Neo4j `:Advisory`, `:Lead` and `:TRUSTS` additions; new endpoints; policy-gate rules for every new tool.
- **New `docs/Evaluation.md`:** baseline vs. platform benchmark covering dataset, splits, the eight metrics and the KEV guard.
- **Updated** `docs/Testing And Verification.md`, `docs/Design.md` (SSVC-tier colours, badges, Leads / Vendor Advisories / Evaluation Benchmark views) and `Claude.md` (additive stack entries, hard nevers 6–7, corrected doc list).
- **Environment constraints at inspection:** Docker and PostgreSQL, Neo4j, Temporal and simulation services are available locally. Trivy, GuardDog, TruffleHog and Go (for `gocsaf/csaf`) are missing on the host. The scanner image now installs pinned Trivy and GuardDog versions; its build is separately verified below. OpenCTI and a private LLM runtime are not part of the Compose stack. Dependency-Track is defined in Compose but is not currently running. Keep live integrations pending until their locked-in services/tools are available; do not substitute other technologies.

### Phase 4: Environment Classification & Vulnerability Intelligence — Code Complete
- **Workflow:** registered `vulnerability.scan` in `DiscoveryWorkflow` after API inventory. The activity consumes dual-mode CMDB, SBOM and traffic feeds; executes Trivy SBOM/image/config scans, OSSF matching, optional GuardDog, Dependency-Track BOM sync and license-policy application; classifies environments; runs bounded Private-VPC CVE applicability and remediation requests; reconciles backports; deterministically deduplicates; and persists results.
- **Persistence:** migration `0003_phase4_findings` creates findings, remediation guidance, verified feedback and automated environment-classification tables. Phase 4 tables are append-only, unique per run/key, and retry-safe. Database fields preserve CVSS, EPSS, applicability, confidence, evidence, versions and duplicate counts.
- **Cached-only extraction:** Phase 5's passive misconfiguration parser is included in the Phase 4 pipeline. It reads cached HTTP/DNS DTOs only and never requests `/.git`, `/.env` or any target.
- **Simulation fixtures:** added an OSV malicious-package record, a KEV entry, an SPDX copyleft policy and a clearly named synthetic SBOM component. Added pinned Trivy 0.76.2 (official SHA-256 verified) and GuardDog 3.2.0 to the scanner image; the worker Compose service mounts the policy/fixture trees and accepts integration settings from `infra/.env`.
- **Local verification:** `pytest tests/unit` passes **378 tests**; `ruff check .`, `ruff format --check .` and strict `mypy app workers adapters db intel ml vuln tests` pass. The Phase 4 migration was applied to the local PostgreSQL database and the Neo4j schema bootstrap completed. Schema migration parity and append-only trigger coverage are included.
- **Live verification pending:** Dependency-Track is not running locally, its API key is unset, the host lacks Trivy/GuardDog (the scanner image is the intended runtime), and no private LLM runtime is configured. The full scanner image build first failed after repeated DNS failures downloading `nvidia-nccl-cu13`; its cached retry then failed extracting scikit-learn because the Docker host ran out of disk space (3.1 GiB available, filesystem 99% used). The Go-tools image stage now builds for arm64, verifies the arm64 Cloudlist release checksum, runs Cloudlist, and successfully executes Wappalyzer offline against a synthetic capture. Free Docker disk space, build the full scanner image, provide a Dependency-Track API key and private `LLM_BASE_URL`, then run `make discover-lab` and verify persisted findings/classifications against the simulation. No live Phase 4 result is claimed until these checks pass.

### Phase 5: Exposure, Threat & Third-Party Intelligence — Code and Unit-Verified
- **Adapters and workflow:** Added Mode A fixtures and Mode B adapters for OpenCTI GraphQL/STIX, TAXII 2.1 collection objects, public ransomware feeds, TruffleHog public Git repositories (`--no-verification`), CSAF provider downloads, RSS/Atom and JSON status-page incidents. Registered `intelligence.collect` after vulnerability analysis in the Temporal workflow.
- **Policy and safety:** Python feed requests require HTTPS, exact-host allowlisting, per-request policy audit, and disallow redirects. Direct requests to `au.bank.in` are denied even if the host is mistakenly allow-listed. Leads are redacted and start as `LEAD_UNCORROBORATED`; raw TruffleHog output and secret values are not persisted.
- **Persistence and graph:** Migration `0004_phase5_intelligence` adds append-only lead/advisory snapshots and status-event tables. PostgreSQL persistence is retry-safe; analyst-only status transitions append history. Neo4j stores vendors/advisories and links advisories to already-discovered technology nodes by exact product/version name.
- **Cached misconfiguration:** SPF/DMARC absence findings rely only on existing cached DNS records; the extractor performs no network requests.
- **Local verification:** `pytest tests/unit` passes **407 tests**; `ruff check .`, `ruff format --check .`, and `mypy app workers adapters` pass.
- **Pending live verification and known boundary:** The Phase 5 PostgreSQL migration applied successfully to the local database and the Neo4j schema bootstrap succeeded; data projection and the Temporal Mode A workflow have not been exercised end to end. The scanner worker image is not built, `trufflehog` and `csaf_downloader` are unavailable on the host, Dependency-Track is stopped, and OpenCTI/private LLM services are not configured. Live OpenCTI/TAXII/ransomware feeds and genuine CSAF signature verification remain unverified. The `csaf_downloader` is gated at its provider URL and uses `--trusted_only`, but its subsequent provider-metadata requests are not individually audited by the Python gate; constrain and verify scanner egress before enabling Mode B CSAF. Full CSAF 2.1 schema conformance remains unverified. Authenticated API endpoints and dashboard views remain Phase 8.

### Phase Status Tracker
- **Phase 1 (Foundation & Policy Gate):** Complete. Static checks, 135 unit tests and 6 live integration tests pass. Only the BBOT allowlist reconciliation remains, deferred to Phase 3.
- **Phase 2 (Dual-Mode Adapters & Sim):** Complete for Mode A. 247 unit tests pass and the sim stack is verified live. Mode B payload shapes still need confirming against the bank's systems before cutover.
- **Phase 3 (L1 Discovery & L2 Tech/API):** Code complete; static checks and 366 unit tests pass. The live run (scanner image build, `make discover-lab`, integration test, BBOT reconciliation) is pending; see below.
- **Phase 4 (Env Classifier & Vulnerability Intelligence, incl. Workstreams C, D-Trivy):** Code complete and unit/static-verified; local PostgreSQL migration and Neo4j bootstrap pass. Live Dependency-Track, scanner-image and private-LLM execution pending.
- **Phase 5 (Exposure, Threat & Third-Party Intelligence, Workstreams B, D-extractor, E):** Code and unit-verified; live service/tool verification pending, with the CSAF egress restriction noted above.
- **Phase 6 (Graph Paths, SSVC Risk, Dedup, Remediation & Diffs, Workstreams A, F):** Complete and verified live in Mode A (see "Phases 6-8" below). Dependency-Track fixed-version data and a stronger path-narrator model remain pending.
- **Phase 7 (Evaluation Harness, Workstream G):** Complete (see "Phases 6-8" below).
- **Phase 8 (FastAPI, Next.js + Sigma.js & Hardening, Workstream H):** Complete for Mode A, verified in a real browser (see "Phases 6-8" below). Enterprise single sign-on is unverified.

### Phases 6-8: risk engine, benchmark, API and dashboard (branch `risk-eval-dashboard`)
- **Phase 6:** `backend/risk/` (versioned, hashed `infra/risk_rules.yml`; CISA SSVC; CVSS-BE through the `cvss` library; exact Expected Risk in `Decimal`; Bayesian attack graph with exact inference), `backend/snapshots/` (diff, SIEM/Jira/ServiceNow webhooks behind a new audited gate check), BIA and trust-link feed (`sim/bia/bia.json`), migration 0005 (`score_records`, `bia_snapshots`, `vex_events`, `finding_status_events`, `webhook_deliveries`, all append-only), `risk.score` and `snapshots.diff` activities, trust links and attack-path reads in Neo4j, a path narrator with a deterministic fallback.
- **Phase 7:** seeded dataset generator with `--check`, `backend/evaluation/`, migration 0006, `make eval`. Result on the test split (71 issues, 19 truly actionable): platform precision 0.45 vs 0.28, false positives down 61%, duplicate rate 0% vs 39%, better calibration, and no KEV-listed actionable finding missed; platform recall is lower (0.53 vs 0.63), and the two systems tie on environment accuracy. Labels are a stated rule, not analyst judgement.
- **Phase 8:** FastAPI gateway (`backend/app/`, OIDC bearer validation, RBAC, audit, CSV export) and the Next.js dashboard (`frontend/`): Executive Overview, six inventories, Sigma.js 3 WebGL graph with evidence drawer and highlighted shortest attack path, leads, vendor advisories, diffs, evaluation benchmark, audit ledger.
- **Verified live (2026-12-20):** a full `make discover-lab` run completes all 8 steps; 23 live integration tests pass (real tokens from the mock OIDC server, Postgres, Neo4j, Temporal, throwaway-database migrations); 9 Playwright tests pass in Chromium including the WebGL graph; 560+ backend and 49 frontend unit tests pass; ruff, mypy, eslint, tsc and the production build are clean.
- **Bugs found by the live runs and fixed:** the weak local LLM overrode the inventory's own environment (no asset counted as Prod); the classifier's top-two could repeat one label; a failed step made the diff report every finding as REMOVED, and a partial run could be a diff baseline; WAF request ids (UUIDs) appeared in evidence and are now shortened; Neo4j `shortestPath` failed when the target was itself an entry asset; `uvicorn` was not a declared dependency; Sigma touched WebGL during server rendering; the destructive migration tests were pointed at the live database (they now use a throwaway one).
- **Known limits, pending a full environment:** Dependency-Track (so no CVE findings come from the simulated SBOMs and the CVE judge runs only on synthetic input); GuardDog over a real network; the enterprise SSO flow against a real identity provider; the benchmark's AI answers are recorded, not live; the 1.5B local model is a stand-in and often answers "unknown" or breaks the output format; OpenCTI and live ransomware feeds.
- **Environment notes:** OrbStack data lives on the external SSD (a drop kills Docker); the Mac has 8 GB of RAM, so running the LLM, Docker and Node tooling together can stop OrbStack's engine; the worker runs a thin overlay on `praman/scanner:0.4.0` (the canonical build is `infra/scanner/Dockerfile`, which was also fixed).

### Live verification, 2026-12-20 (OrbStack, arm64, scanner image + Mode A simulation)
- **Verified live:** `make discover-lab` completes (all 7 steps `ok`, no errors): 8 hosts, 67 technology detections, exactly 2 `SHADOW_API`, 15 findings with 15 remediation drafts (29 across two runs written by the private LLM, 1 rule fallback), 10 environment classifications, 2 threat leads, 3 vendor advisories. Integration tests pass (Temporal, Neo4j schema, Phase 3 lab discovery end to end); migrations 0001-0004 round-trip on a throwaway database; audit/immutability triggers hold. No finding was suppressed or VEX-changed by the LLM (`vex_state` empty).
- **Bugs found only by the live run, fixed:** (1) Dockerfile: global `ARG`s were empty inside the `go-tools` stage; TruffleHog now installs from its checksum-verified release binary (its `go.mod` has `replace` directives) and `csaf_downloader` builds from the pinned commit (no tagged release). (2) `trivy config` does not accept `--scanners`. (3) GuardDog could not write its package lists as the non-root worker user. (4) One package GuardDog could not fetch failed the whole vulnerability scan; failures are now per-package and reported as `guarddog_failed=N`. Regression tests added.
- **Private LLM (Mode A):** Ollama service in `sim/docker-compose.sim.yml` (internal network only, pinned `0.40.24`) serving `praman-judge` built from `qwen2.5:1.5b-instruct` (`infra/ollama/Modelfile`, `make llm-up llm-pull`). `num_thread 4` is required: the default 8 threads ran at 0.3 tok/s on the 8-core VM, 4 threads at about 22 tok/s. The client validates and retries; a 1.5B model sometimes returns out-of-range probabilities and the pipeline falls back safely. Public LLM hosts (for example Groq) remain refused by design (CLAUDE.md hard never 2).
- **Still pending a full environment:** Dependency-Track (not running; the local run used `DTRACK_SYNC_ENABLED=false`), GuardDog over the network (local run used `GUARDDOG_ENABLED=false` because package downloads were too slow; the binary was verified separately), CVE findings from the simulated SBOMs (none were produced without Dependency-Track, so the CVE judge was only exercised on a synthetic finding), OpenCTI and live ransomware/CSAF feeds, a larger LLM for judge quality, the packet-capture passive guarantee, and Playwright (Phase 8).

### Pending Colleague Environment Verification
#### Phase 1: checks 1-6 verified live (see "Live Docker Verification"); check 7 remains for Phase 3
Run from the repo root on a machine with Docker:
1. `cp infra/.env.example infra/.env && docker compose -f infra/docker-compose.yml up -d`. Expected: every long-running service is `healthy`/`running`, and `redpanda-init`, `dtrack-secret-init` and `dtrack-initializer` exit 0. Check with `docker compose -f infra/docker-compose.yml ps -a`.
2. Confirm the Temporal healthcheck command works in `temporalio/auto-setup:1.29.7` (`temporal operator cluster health`). If the image lacks the `temporal` CLI, the container shows `unhealthy` and `temporal-ui` will not start.
3. Confirm Hyades 5.6.0 boots against the shared Postgres (`docker compose logs dtrack-apiserver`), and that `curl http://127.0.0.1:8081/api/version` returns version `5.6.x`.
4. `cd backend && uv sync --all-extras && alembic upgrade head`. Expected: migrates cleanly against `easm`.
5. `cd backend && python -m db.bootstrap_graph`. Expected: Neo4j constraints and indexes are created. It is idempotent, so a second run must also succeed.
6. `cd backend && pytest tests/integration -v` (point `PRAMAN_IT_POSTGRES_DSN` at a disposable DB, since it downgrades and re-upgrades). Expected: 6 passed. Covers the migration round-trip, `audit_logs` UPDATE/DELETE/TRUNCATE rejection, `scan_runs` policy-hash CHECK and DELETE rejection, Neo4j schema idempotency and upsert, Temporal health, and the Dependency-Track version.
7. On the BBOT runner image (Phase 3), run `bbot -l -rf passive` and reconcile the output with `bbot.passive_module_allowlist` in `infra/target_policy.yml`. The allowlist must contain only modules that BBOT itself flags `passive`.

#### Phase 2: Mode A simulation stack (all checks verified live; kept as the re-run procedure)
Run from the repo root after the Phase 1 stack is up:
1. `docker compose -f infra/docker-compose.yml -f sim/docker-compose.sim.yml up -d --build`. Expected: the 6 `labbank-*` containers and `sim-webhook` report `healthy`, and `mock-oidc` is `running`.
   - The labbank containers bind port 80 as a non-root user through the `net.ipv4.ip_unprivileged_port_start=0` sysctl. If the Docker host refuses that sysctl, they will fail to start.
2. `docker run --rm --network labbank-sim curlimages/curl -s -o /dev/null -w '%{http_code}\n' http://payments.labbank.local/payments/v2/debug/ledger/ACC123456`. Expected: `200` (shadow route reachable).
   - Repeat with `http://netbanking.labbank.local/netbanking/v1/accounts`. Expected: `401`.
3. `curl -s http://127.0.0.1:8090/labbank/.well-known/openid-configuration` returns a discovery document.
   - Then `curl -s -X POST http://127.0.0.1:8090/labbank/token -d grant_type=client_credentials -d client_id=praman -d client_secret=lab -d scope=praman:analyst`. Expected: the returned JWT decodes to `"roles": ["analyst"]`. This confirms mock-oauth2-server 8.1.0 honours `sim/oidc/config.json`.
4. `curl -s -X POST http://127.0.0.1:9000/siem -H 'Content-Type: application/json' -d '{"event":"probe"}'` then `curl -s http://127.0.0.1:9000/received/siem`. Expected: the probe payload is echoed back.
5. Adapter health against the running sim:
   ```
   cd backend && AUTH_SSO_INTEGRATION=oidc_mock://http://127.0.0.1:8090/labbank python -c "import asyncio; from app.config import Settings; from adapters.registry import adapter_runtime; exec('async def m():\n async with adapter_runtime(Settings()) as s:\n  [print(h.adapter, h.ok, h.detail) for h in await s.health()]'); asyncio.run(m())"
   ```
   Expected: all 6 feeds print `True`.

#### Phase 2: Mode B live payload shapes (to confirm against the bank's actual product versions before cutover)
The adapters are tested against documented payload formats. Confirm each against the versions the bank runs, and record any field remaps (`?map.<field>=...`) in the deployment env:
1. **ServiceNow:** the CMDB table and custom column names (`u_application`, `u_criticality`, `u_internet_facing`) exist, and `sysparm_display_value=true` returns display strings.
2. **NetBox:** custom fields `application`, `owner_group`, `environment`, `criticality`, `internet_facing` and `lifecycle_status` exist on IP addresses, and the `dns_name__empty=false` filter is supported by the NetBox version in use.
3. **Kong:** the Admin API `/{workspace}/files` collection is available. It belongs to the Kong Gateway Enterprise Dev Portal and is absent in newer Konnect-only setups. If unavailable, switch `API_SPEC_SOURCE` to `git://` or `apigee://`.
4. **Apigee API hub:** `apis → versions → specs → :contents` listing works with the worker's workload-identity token.
5. **Pixie:** `px run px/http_data -o json` row keys (`time_`, `req_method`, `req_path`, `resp_status`, `remote_addr`, `req_headers`) and the encoding of `time_`.
6. **Hubble:** `hubble observe --protocol http --type l7 -o jsonpb` flow layout (`flow.l7.type`, `flow.l7.http.{code,method,url,headers}`, `flow.IP.destination`).
7. **cloudlist:** `-json` output keys (`provider`, `id`, `service`, `public`, `public_ipv4`, `private_ipv4`, `dns_name`).
8. **Dependency-Track:** `GET /api/v1/bom/cyclonedx/project/{uuid}?format=json&variant=inventory` works with an API key holding `VIEW_PORTFOLIO`.

#### Phase 3: live verification (pending: Docker daemon was not running when Phase 3 was completed)
Run from the repo root with Docker Desktop running:
1. `make up`. Expected: `alembic upgrade head` applies `0002_phase3_evidence` cleanly.
2. `make scanner-build`. Expected: the image builds, and its final step confirms all 10 CLIs are on `PATH`.
   - If a pinned version fails to resolve, bump it in `infra/scanner/Dockerfile` and note it here.
   - Also check that the wsdl-reader `MethodMeta::location()` / `action()` accessors still match 0.35.0.
3. `make worker-up && make worker-logs`. Expected: `praman worker on temporal:7233 queue=praman-scans PASSIVE_ONLY=False`.
4. `make bbot-reconcile`. Expected: `OK` (this also closes Phase 1 check 7).
   - For any `REMOVE` line, delete that module from `bbot.passive_module_allowlist`.
   - Rerun `pytest tests/unit/test_policy_gate.py` afterwards.
5. `make discover-lab`. Expected: `"status": "COMPLETED"` with `inventory_apis.counts.shadow_apis == 2`.
6. `cd backend && PRAMAN_IT_POSTGRES_DSN=postgresql+asyncpg://easm:easm@127.0.0.1:5433/easm uv run pytest tests/integration/test_discovery_lab.py -v`. Expected: passes. It checks:
   - AC-3 in Postgres;
   - evidence and confidence on every row;
   - audited lab-only fetches;
   - 2 shadow `:API` nodes in Neo4j.
7. **Confirm real tool output formats against the parsers.** The unit tests use the documented formats:
   - `mitmproxy2swagger` honours pre-seeded `x-path-templates` without `ignore:` prefixes;
   - `openapi-diff --json` key `newEndpoints[].pathUrl/method`;
   - `retire --outputformat json` key `data[].results[]`;
   - Semgrep metavariables `$METHOD` / `$PATH` / `$MAPPING`;
   - BBOT 3.1 `-om json` → `<out>/<name>/output.json` with `dns_children`.
8. **Not part of these checks:** a passive run against `au.bank.in` (`start_scan --domain au.bank.in --confirm`) is an outward action, run by the developer only when they decide to. Optional keys: `URLSCAN_API_KEY`, `BBOT_SECRETS_PATH`.
9. **Mode B shapes to confirm:**
   - the Coroot applications API path and payload (`name`, `types`);
   - the osquery result-log location on the bank's hosts.

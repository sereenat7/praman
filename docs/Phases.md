# Phase-by-Phase Execution Plan

All work is ordered strictly by technical dependency with zero time estimates.

## Environment-Constraint Protocol (Applies to Every Phase)
If any required runtime, container service, or database (Docker, PostgreSQL, Neo4j, Temporal, Dependency-Track, eBPF agents, or local LLM) is unavailable on the local machine:
1. **Do NOT** replace, downgrade, or simplify the locked-in stack (e.g., never substitute SQLite, NetworkX, or APScheduler).
2. **Report** the exact missing service to the developer.
3. **Write the complete production code** for the locked-in stack anyway, run all static checks (`ruff`, `mypy`, `tsc`, `eslint`) and mocked unit tests (`pytest tests/unit`, `pnpm test`), and record pending live integration checks in `CHANGELOG.md` for colleague verification.

---

## Phase 1: Repository Foundation, `TARGET_POLICY` Gate & Core Infra
- **Objectives:** Initialize monorepo, Docker Compose core stack (Postgres, Neo4j, Temporal, Dependency-Track), `TARGET_POLICY` schema & enforcement gate, and Alembic/Neo4j base schemas.
- **Files to Create:** `infra/docker-compose.yml`, `infra/target_policy.yml`, `infra/bbot_secrets.example.yml`, `backend/pyproject.toml`, `backend/workers/policy_gate.py`, `backend/db/models.py`, `backend/db/neo4j_repo.py`, `backend/db/migrations/`.
- **Verification:** `ruff check`, `mypy`, and unit tests verifying `policy_gate.py` blocks active BBOT/Nuclei flags on `au.bank.in` (`PASSIVE_ONLY=true`) and allows them only on `labbank.local`.
- **Definition of Done:** Core schemas migrate cleanly, policy gate passes 100% of negative/positive tests, and Docker infra boots cleanly in a full environment.

## Phase 2: Dual-Mode Adapter Contracts & Mode A Simulation Stack
- **Objectives:** Build plug-and-play adapter interfaces and the complete `sim/` Docker environment (`labbank.local` mock banking services, CMDB CSV, OpenAPI/WSDL/GraphQL specs, synthetic WAF logs with undocumented shadow endpoints, sample CycloneDX SBOMs, mock cloudlist JSON, mock OIDC).
- **Files to Create:** `backend/adapters/base.py`, `backend/adapters/mode_a_sim.py`, `backend/adapters/mode_b_live.py`, `sim/docker-compose.sim.yml`, `sim/data/`, `sim/specs/`, `sim/logs/`, `sim/sboms/`.
- **Verification:** Unit tests verifying identical normalized DTO outputs from Mode A and Mode B adapters; Mode A simulation container health checks.
- **Definition of Done:** Flipping adapter env vars switches cleanly between Mode A and Mode B DTOs without touching downstream logic.

## Phase 3: L1 Passive Discovery & L2 Tech/API Intelligence
- **Objectives:** Implement Temporal workflows for BBOT (`-rf passive --no-deps`) + URLScan.io on `au.bank.in`, offline `wappalyzergo` + `retire.js` runner, T3.1 adapters (`syft`/`cdxgen`, `coroot`/`osquery`, `cloudlist`), and T2.2 API pipeline (`Semgrep`, OpenAPI/WSDL/GraphQL parsers, `mitmproxy2swagger`, `openapi-diff`).
- **Files to Create:** `backend/workers/workflows.py`, `backend/workers/activities_discovery.py`, `backend/workers/activities_tech.py`, `backend/workers/activities_api.py`.
- **Verification:** Unit tests parsing sample BBOT JSON, `wappalyzergo` output, CycloneDX SBOMs, and `openapi-diff` detecting seeded shadow APIs from `sim/logs/waf_access.jsonl`.
- **Definition of Done:** All T1.1–T1.3, T2.2, and T3.1 extractors emit evidence-backed, confidence-scored DTOs into Postgres and Neo4j.

- **As built:**
  - Design, confidence tables and safety guarantees: [`Discovery And Intelligence.md`](Discovery%20And%20Intelligence.md); decision record: [`adr/0002-passive-fingerprinting-from-archives.md`](adr/0002-passive-fingerprinting-from-archives.md).
  - Parsers and decision logic live in `backend/intel/`, the activities in `backend/workers/activities_*.py`, and the scanner image in `infra/scanner/Dockerfile`.

## Phase 4: L2 Hybrid Environment Classifier & L3 Vulnerability/AI Engine
- **Objectives:** Implement the 3-tier Hybrid Environment Classifier (Snorkel LFs -> GLiClass -> SetFit promotion -> Private-VPC LLM fallback), OWASP Dependency-Track v5.1+ SBOM ingestion + CVE/EPSS/KEV/VEX sync, Private-VPC LLM CVE Applicability Judge, and lab-gated Nuclei runner.
- **Files to Create:** `backend/ml/env_classifier.py`, `backend/ml/snorkel_lfs.py`, `backend/ml/llm_client.py`, `backend/ml/cve_judge.py`, `backend/workers/activities_vuln.py`.
- **Verification:** Unit tests for Snorkel LF consensus, `<0.75` confidence routing to `Unclassified (Low Confidence)` on sparse DNS assets, and mocked Dependency-Track + LLM Judge VEX output schema validation.
- **Definition of Done:** T2.1, T3.2, and T3.3 execute end-to-end with deterministic fallbacks and zero external LLM calls.

## Phase 5: L4 Neo4j Supply-Chain Paths, Risk Scorer & Diff Engine
- **Objectives:** Implement Neo4j multi-hop attack-path queries (`Asset -> API/Tech -> ThirdParty -> CVE`), Private-VPC LLM attack-path narrator, Multi-Factor Risk Scorer (`0–100`), PostgreSQL immutable snapshot diffing, and SIEM/Jira/ServiceNow webhook dispatcher.
- **Files to Create:** `backend/db/neo4j_paths.py`, `backend/app/risk_scorer.py`, `backend/workers/activities_diff.py`, `backend/workers/webhooks.py`.
- **Verification:** Unit tests for risk-score determinism (KEV + Internet-Facing + Prod > Dev), structural diff detection (`ADDED`/`REMOVED`/`MODIFIED`), and Cypher query syntax validation.
- **Definition of Done:** T4.1, T4.2, T5.1, and T5.2 produce verified attack paths, risk scores, and webhook payloads.

## Phase 6: L5 FastAPI Gateway, Next.js + Sigma.js Dashboard & Hardening
- **Objectives:** Build FastAPI `/api/v1` endpoints with OIDC/SAML RBAC, Next.js Executive Overview, 6 inventory pages, Sigma.js WebGL interactive graph + evidence/confidence side-drawer, and RBI-compliant audit export.
- **Files to Create:** `backend/app/main.py`, `backend/app/auth.py`, `backend/app/routers/`, `frontend/src/app/`, `frontend/src/components/AttackGraph.tsx`, `frontend/src/components/InventoryTable.tsx`.
- **Verification:** `pnpm lint`, `pnpm tsc --noEmit`, `pnpm build`, `vitest`, FastAPI RBAC unit tests (`401`/`403`), and Playwright E2E suite in full colleague environment.
- **Definition of Done:** All 18 UC4 bullets pass acceptance criteria in Mode A and are verified ready for Mode B cutover.

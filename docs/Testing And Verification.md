# Testing & Verification Strategy

## 1. Two-Tier Verification Split (Local vs. Full Colleague Environment)

### Tier A: Runnable Locally Without Full Infrastructure
Executed on any developer machine via `pytest tests/unit`, `ruff`, `mypy`, `pnpm test`, `pnpm tsc --noEmit`, and `pnpm build`:
- **`TARGET_POLICY` Gate Tests:** Confirm active BBOT modules (`spider`, `paramminer`) and `nuclei` raise `PolicyViolationError` when target is `au.bank.in` (`PASSIVE_ONLY=true`), and succeed only for `labbank.local`.
- **Adapter Contract Tests:** Verify Mode A (`sim/`) and Mode B (mocked HTTP) adapters return identical Pydantic DTO schemas.
- **Parser & Diff Unit Tests:** Validate BBOT JSON event parsing, `wappalyzergo`/`retire.js` normalization, CycloneDX SBOM parsing, `mitmproxy2swagger` + `openapi-diff` shadow-API detection, and PostgreSQL structural diff logic.
- **ML & Risk Scorer Tests:** Verify Snorkel LF voting, sparse DNS-only -> `Unclassified (Low Confidence)`, deterministic multi-factor risk scoring (`0–100`; required cases in [`Risk Scoring.md`](Risk%20Scoring.md) §11), and LLM JSON output schema validation using mocked `LLM_BASE_URL` responses.
- **FastAPI RBAC & Schema Tests:** Verify JWT role enforcement (`401` unauthenticated, `403` `auditor` on `POST /scans/trigger`).
- **Frontend Unit & Type Tests:** Verify TypeScript compilation, Sigma.js graph transformer logic, and inventory table rendering.

### Tier B: Requires Full Colleague Environment (Docker Infra + `sim/`)
Executed via `pytest tests/integration` and `pnpm playwright test` with `infra/docker-compose.yml` + `sim/docker-compose.sim.yml` running:
- **End-to-End Mode A Workflow:** Temporal executes passive BBOT on `au.bank.in` + Mode A adapters on `labbank.local`, populates Neo4j + PostgreSQL, syncs Dependency-Track v5.1+, and runs Private-VPC LLM triage.
- **Shadow API & Tech Completeness:** Verify `labbank.local` synthetic WAF logs + specs yield expected `SHADOW_API` rows and `syft`/`coroot`/`cloudlist` populate OS/DB/cloud rows with `High` confidence.
- **Neo4j Attack-Path & WebGL Rendering:** Playwright verifies Sigma.js renders graph nodes/edges, clicking a finding opens its raw evidence + confidence drawer, and audit logs record the session.
- **Packet-Level Passive Guarantee:** Network capture (`tcpdump` on runner container) during `au.bank.in` run confirms zero active exploit/port-scan packets leave toward `au.bank.in`.

## 2. Accuracy & Error-Handling Benchmarks
- **Environment Classifier:** Track precision/recall on held-out labeled banking assets; automatically promote GLiClass -> SetFit once `>=10` verified labels exist per class; abstain (`Unclassified`) below `0.75` confidence.
- **CVE False-Positive Reduction:** Track percentage of raw SBOM/tech CVEs suppressed with documented VEX/AI applicability reasoning without dropping any KEV-listed exploitable vulnerability.
- **Graceful Degradation:** URLScan.io rate limits, unreachable `LLM_BASE_URL`, or partial adapter failures must retry via Temporal backoff and surface partial-run warnings in UI without crashing the pipeline.

## 3. Pre-Release Verification Checklist
- [ ] Zero active modules permitted on `au.bank.in` (`policy_gate.py` verified + packet check passed).
- [ ] All 6 UC4 tasks (18 bullets) verified `Complete` in Mode A end-to-end run.
- [ ] Zero external LLM endpoints configured (`LLM_BASE_URL` points strictly to private VPC).
- [ ] PostgreSQL `audit_logs` table enforces append-only permissions.
- [ ] All `ruff`, `mypy`, `pytest tests/unit`, `pytest tests/integration`, `pnpm lint`, `pnpm tsc --noEmit`, `pnpm build`, and `playwright` checks pass.
- [ ] `CHANGELOG.md` updated with zero pending environment verification items.

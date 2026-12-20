# Testing & Verification Strategy

## 1. Two-Tier Verification Split (Local vs. Full Colleague Environment)

### Tier A: Runnable Locally Without Full Infrastructure
Executed on any developer machine via `pytest tests/unit`, `ruff`, `mypy`, `pnpm test`, `pnpm tsc --noEmit`, and `pnpm build`:
- **`TARGET_POLICY` Gate Tests:** Confirm active BBOT modules (`spider`, `paramminer`) and `nuclei` raise `PolicyViolationError` when target is `au.bank.in` (`PASSIVE_ONLY=true`), and succeed only for `labbank.local`. TruffleHog adapter invocations include `--no-verification`; Python HTTP feed requests use exact-host allowlisting, HTTPS, audit events and no redirects. The `gocsaf` provider downloader's subsequent requests still require runtime egress restriction before live use.
- **Adapter Contract Tests:** Verify Mode A (`sim/` fixtures) and Mode B (mocked HTTP/CLI) adapters return identical Pydantic DTO schemas, including the new feeds: BIA, vendor register, threat intel, ransomware claims, code leaks, malicious packages and vendor advisories.
- **Parser & Diff Unit Tests:** Validate BBOT JSON event parsing, `wappalyzergo`/`retire.js` normalization, CycloneDX SBOM parsing, `mitmproxy2swagger` + `openapi-diff` shadow-API detection, and PostgreSQL structural diff logic. New parsers: STIX/TAXII 2.1 objects, RansomLook / Ransomware.live records, TruffleHog JSON, OSV malicious-package records, GuardDog JSON, Trivy JSON (vulnerabilities with distro status, misconfigurations), Dependency-Track license violations, CSAF 2.0/2.1 documents, RSS/Atom and JSON status-page incidents.
- **Guardrail Tests:**
  - no raw secret survives redaction anywhere (DTOs, logs, rows);
  - leads are always `LEAD_UNCORROBORATED` on creation and only an analyst action changes them;
  - leads never reach scoring;
  - the misconfiguration extractor performs no network I/O (enforced with a socket guard);
  - public LLM hosts are rejected.
- **ML, Risk & Dedup Tests:**
  - Snorkel LF voting; sparse DNS-only → `Unclassified (Low Confidence)`.
  - SSVC (CISA) and Expected Risk: the required cases in [`Risk Scoring.md`](Risk%20Scoring.md) §11, including all 36 table cells and every worked example.
  - Exact Decimal/NUMERIC handling.
  - Deterministic dedup: shuffled input gives an identical result, highest-confidence evidence becomes primary, `duplicate_rate` is correct.
  - Fixed-version selection.
  - LLM JSON schema validation (judge, compensating controls, path narrator) using mocked `LLM_BASE_URL` responses, plus the deterministic fallback when it is unreachable.
- **Evaluation Harness Tests:** metric formulas against hand-computed fixtures, determinism for a fixed seed, split isolation ([`Evaluation.md`](Evaluation.md) §6).
- **FastAPI RBAC & Schema Tests:** Verify JWT role enforcement (`401` unauthenticated, `403` `auditor` on `POST /scans/trigger`, lead status, VEX acceptance and remediation status). Responses never contain internal IDs.
- **Frontend Unit & Type Tests:** Verify TypeScript compilation, Sigma.js graph transformer logic, inventory table rendering, SSVC/License/Malicious badges, Expected Risk formatting (integer + raw), and the Leads, Vendor Advisories and Evaluation Benchmark views.

### Tier B: Requires Full Colleague Environment (Docker Infra + `sim/`)
Executed via `pytest tests/integration` and `pnpm playwright test` with `infra/docker-compose.yml` + `sim/docker-compose.sim.yml` running:
- **End-to-End Mode A Workflow:** Temporal executes passive BBOT on `au.bank.in` + Mode A adapters on `labbank.local`, populates Neo4j + PostgreSQL, syncs Dependency-Track v5.1+, and runs Private-VPC LLM triage.
- **Shadow API & Tech Completeness:** Verify `labbank.local` synthetic WAF logs + specs yield expected `SHADOW_API` rows and `syft`/`coroot`/`cloudlist` populate OS/DB/cloud rows with `High` confidence.
- **Supply-Chain & Threat Tooling:** real Trivy, GuardDog, TruffleHog and `gocsaf` binaries in the scanner image produce AC-8 to AC-11 results on seeded fixtures. Dependency-Track license policies evaluate the seeded SBOM. PostgreSQL dedup and `NUMERIC` round-trip are verified live. Restrict and verify `gocsaf` follow-on egress before enabling Mode B CSAF collection.
- **Neo4j Attack-Path & WebGL Rendering:** Playwright verifies Sigma.js renders graph nodes/edges, clicking a finding opens its raw evidence + confidence drawer, and audit logs record the session.
- **Packet-Level Passive Guarantee:** Network capture (`tcpdump` on runner container) during `au.bank.in` run confirms zero active exploit/port-scan packets leave toward `au.bank.in`.

## 2. Accuracy & Error-Handling Benchmarks
- **Environment Classifier:** Track precision/recall on held-out labeled banking assets; automatically promote GLiClass -> SetFit once `>=10` verified labels exist per class; abstain (`Unclassified`) below `0.75` confidence.
- **Baseline vs. Platform:** the evaluation harness reports Precision, Recall, F1, FP reduction %, Duplicate Rate, Evidence Coverage %, Confidence Calibration and Time-to-Detect ([`Evaluation.md`](Evaluation.md)).
- **CVE False-Positive Reduction:** Track percentage of raw SBOM/tech CVEs suppressed with documented VEX/AI applicability reasoning without dropping any KEV-listed exploitable vulnerability (KEV guard = 0).
- **Graceful Degradation:** URLScan.io, RansomLook/Ransomware.live or OpenCTI rate limits, unreachable `LLM_BASE_URL`, or partial adapter failures must retry via Temporal backoff and surface partial-run warnings in UI without crashing the pipeline.

## 3. Pre-Release Verification Checklist
- [ ] Zero active modules permitted on `au.bank.in` (policy gate verified + packet check passed), including every new tool's non-passive form.
- [ ] All T1–T8 capabilities verified `Complete` in a Mode A end-to-end run.
- [ ] Zero external LLM endpoints configured (`LLM_BASE_URL` points strictly to private VPC).
- [ ] No raw leaked secret stored anywhere; all leads created as `LEAD_UNCORROBORATED`.
- [ ] PostgreSQL `audit_logs` table enforces append-only permissions.
- [ ] Evaluation report generated on the `test` split with KEV guard = 0.
- [ ] All `ruff`, `mypy`, `pytest tests/unit`, `pytest tests/integration`, `pnpm lint`, `pnpm tsc --noEmit`, `pnpm build`, and `playwright` checks pass.
- [ ] `Changelog.md` updated with zero pending environment verification items.


## 4. As built: what runs where (Phases 6 to 8)

| Layer | Command | Needs |
|---|---|---|
| Backend lint, types, unit tests | `cd backend && ruff check . && ruff format --check . && mypy app workers adapters risk snapshots db ml intel vuln evaluation && pytest tests/unit` | nothing |
| Live integration (Postgres, Neo4j, Temporal, API with real tokens) | `make integration-fast` | `make up`, a finished `make discover-lab`; destructive tests use a throwaway `praman_it` database |
| Frontend lint, types, unit tests | `make ui-test` | nothing |
| Browser end to end | `cd frontend && pnpm exec playwright test` | the live stack, the API and the built UI; starts the last two itself |
| Benchmark | `make eval` | `make migrate` |

Covered by tests: all 36 SSVC cells against the CERT/CC CSV; every worked example in `Risk Scoring.md` section 8; exact `NUMERIC` round trip; append-only tables; the benchmark's metrics against hand-computed fixtures, determinism and tune/test isolation; `401` and `403` on every route; no response containing a database id or a graph element id; the Sigma.js graph rendering from Neo4j in a real browser.

Still pending a full environment: Dependency-Track, the packet-level passive guarantee, GuardDog over a real network, OpenCTI and live ransomware feeds, enterprise SSO against a real identity provider.

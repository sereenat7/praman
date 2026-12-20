# Phase-by-Phase Execution Plan

Work is ordered strictly by technical dependency. No timeframes or deadlines appear here.

Each phase is defined by **capabilities, contracts, acceptance criteria and architectural boundaries**. Module and file names are chosen during implementation to fit the existing codebase, and are recorded in the "As built" notes and in `Changelog.md` after the phase lands.

## Environment-Constraint Protocol (Applies to Every Phase)
If any required runtime, container service, database or tool (Docker, PostgreSQL, Neo4j, Temporal, Dependency-Track, OpenCTI, Trivy, GuardDog, TruffleHog, gocsaf, eBPF agents, or a local LLM) is unavailable on the local machine:
1. **Do NOT** replace, downgrade, or simplify the locked-in stack (e.g., never substitute SQLite, NetworkX, or APScheduler).
2. **Report** the exact missing service or tool to the developer.
3. **Write the complete production code** for the locked-in stack anyway, run all static checks (`ruff`, `mypy`, `tsc`, `eslint`) and mocked unit tests (`pytest tests/unit`, `pnpm test`), and record pending live integration checks in `Changelog.md` for colleague verification.

## Architectural boundaries (hold in every phase)
- **Parsers and decision logic are pure** (no I/O) and unit-testable with fixtures; I/O lives in adapters and Temporal activities.
- **Every external tool or feed sits behind a dual-mode adapter** (Mode A sim/fixtures, Mode B live) selected by one `*_SOURCE` env var, and returns the same normalized DTOs in both modes.
- **Every outward action passes the `TARGET_POLICY` gate** first and is audited.
- **Persistence is append-only:** snapshot tables are never updated or deleted; deduplication and rescoring write new rows.
- **All LLM calls go through the single Private-VPC client** with JSON-schema-validated outputs and a deterministic fallback when the LLM is unreachable.

---

## Phase 1: Repository Foundation, `TARGET_POLICY` Gate & Core Infra — **Complete**
- **Capabilities:** monorepo and tooling; core Docker stack (PostgreSQL, Neo4j, Temporal, Dependency-Track v5); deny-by-default `TARGET_POLICY` with hashed policy file; append-only audit trail; base PostgreSQL and Neo4j schemas.
- **Acceptance:** policy gate blocks active BBOT/Nuclei on `au.bank.in` and allows them only on `labbank.local`; schemas migrate; infra boots (verified live).

## Phase 2: Dual-Mode Adapter Contracts & Mode A Simulation Stack — **Complete**
- **Capabilities:** six adapter feeds with identical Mode A / Mode B DTOs; `labbank.local` simulation (services, CMDB, specs, WAF logs with exactly 2 shadow APIs, SBOMs, cloud inventory, mock OIDC).
- **Acceptance:** contract tests prove Mode A/B DTO equality; flipping one `*_SOURCE` switches modes without downstream changes (verified live).

## Phase 3: L1 Passive Discovery & L2 Tech/API Intelligence — **Complete (live run pending)**
- **Capabilities:** Temporal `DiscoveryWorkflow`; BBOT passive + URLScan.io; archive-based fingerprinting; T1.1–T1.3, T2.2, T3.1 extractors with evidence and deterministic confidence into PostgreSQL and Neo4j.
- **As built:** [`Discovery And Intelligence.md`](Discovery%20And%20Intelligence.md), [`adr/0002`](adr/0002-passive-fingerprinting-from-archives.md).

---

## Phase 4: Environment Classification & Vulnerability Intelligence
Covers T2.1, T3.2, T3.3, T3.4 (Trivy), T4.3 (Workstream C), and the remediation data half of T5.3 (fixed versions).

- **Implementation status:** Code and unit coverage are complete. Live verification is pending where local services/tools are unavailable; see `Changelog.md`.
- **Capabilities:**
  - 3-tier hybrid environment classifier (Snorkel LFs → GLiClass cold start → SetFit promotion → Private-VPC LLM fallback below `0.75`), with append-only verified-label storage for model training.
  - Dependency-Track v5.1+ SBOM ingestion and sync of CVEs with CVSS vectors, EPSS, KEV (CISA + ENISA), VEX and fixed/patched versions.
  - Dependency-Track **SPDX license policies** managed as versioned configuration, with violations collected per component.
  - **OSSF malicious-packages** (OSV) matching of SBOM components by ecosystem, name and version.
  - Optional **GuardDog** scanning (PyPI, npm, Go, Rust, GitHub Actions) as a heuristic source.
  - **Trivy** SBOM/image scanning with distro-advisory (backport-aware) results, and IaC/container misconfiguration checks; offline DB mirror in Mode B.
  - Private-VPC LLM CVE Applicability Judge producing schema-valid verdicts with `applicability_probability` and justification.
- **As built:** the Temporal discovery workflow invokes a single Phase 4 activity after API inventory. It gathers the dual-mode CMDB/SBOM/traffic feeds, runs Trivy/OSSF/GuardDog/Dependency-Track, classifies environments, judges CVE applicability through the private LLM client, deterministically deduplicates, creates remediation drafts, and persists append-only findings and environment classifications in PostgreSQL. Analyst feedback submission remains part of the Phase 8 API/UI.
- **Also delivered:** the offline passive misconfiguration extractor analyzes only cached HTTP responses and DNS records. It makes no requests and is included in the Phase 4 finding pipeline; Phase 5 adds cached SPF/DMARC evidence handling.
- **Contracts:** new feeds and findings follow `Architecture.md` §2–§3. Trivy and Dependency-Track results for the same (asset, component, CVE) are reconciled, not double-counted. Distro "fixed" verdicts create VEX drafts, never suppressions.
- **Acceptance:** AC-4, AC-9, AC-10 (Trivy half); classifier abstains below `0.75` on sparse DNS assets; zero external LLM calls.
- **Tests:** Snorkel LF consensus; classifier routing; DT client against recorded payloads; OSV malicious-package matcher (exact, range, all-versions); GuardDog/Trivy output parsers on fixtures; license-policy evaluation; LLM judge schema validation and unreachable-LLM fallback; policy gate admits only passive forms.

## Phase 5: Exposure, Threat & Third-Party Intelligence
Covers T1.4 (Workstream D, passive misconfigurations), T4.4 (Workstream E), T7 (Workstream B).

- **Implementation status:** Mode A fixtures, parsers, adapters, persistence, Temporal integration and unit tests are implemented. Static checks and the backend unit suite pass. Live provider, scanner-image, PostgreSQL/Neo4j, and Temporal verification remain pending; see `Changelog.md`.
- **Capabilities:**
  - **Passive misconfiguration extractor** over cached captures and DNS data already gathered in Phase 3 (HSTS, CSP, X-Frame-Options, SPF, DMARC, archive-evidenced `.git`/`.env`).
  - **Threat-intel and leak-monitoring adapters:** OpenCTI GraphQL/STIX and TAXII 2.1 collection objects, RansomLook and Ransomware.live public APIs, TruffleHog `--no-verification` over public code sources; Mode A uses seeded fixtures and a local seeded repository scanned by the real TruffleHog binary.
  - **Lead ledger:** every match stored as `LEAD_UNCORROBORATED` with source, timestamps, confidence and redacted evidence; analyst-only status transitions, audited.
  - **Vendor advisory collector:** CSAF 2.0/2.1 via `gocsaf/csaf` (trusted-provider download), RSS/Atom feeds and JSON status-page incidents; linked to vendor nodes and exact matching affected product/version technology nodes in Neo4j.
  - **Vendor register:** business criticality per vendor (bank third-party risk register; Mode A seeded) and remediation status per advisory with append-only history.
- **Contracts:** new policy-gate tools for threat-intel queries, TruffleHog and CSAF collection, admitted only in passive form; leads never feed scoring (G5); no raw secrets persisted (G3).
- **Acceptance:** AC-8, AC-10 (extractor half), AC-11.
- **As built:** `intelligence.collect` runs after vulnerability analysis in the Temporal workflow. Threat leads and advisory snapshots/status events are append-only in PostgreSQL; vendor/advisory nodes are projected to Neo4j and advisories link to matching technologies already present for the run. Analyst status transitions are available in the repository layer; authenticated HTTP endpoints and dashboard views remain Phase 8.
- **Security boundary:** all Python HTTP feed requests require HTTPS, exact-host allowlisting, audit and redirect-disabled clients. The `csaf_downloader` process is gated at its configured provider host and uses `--trusted_only`; its provider-metadata follow-on network requests are not individually audited by the Python gate. Do not enable live CSAF collection until its runtime egress is constrained and verified.
- **Tests:** header/DNS misconfiguration rules on captured fixtures; proof that the extractor performs no network I/O; STIX/TAXII, ransomware, TruffleHog, CSAF, RSS and status-page parsers; redaction; gated TAXII pagination and feed-host enforcement; seeded Mode A collection; deterministic deduplication and analyst-only status transitions. Live signature verification, full CSAF 2.1 schema conformance, scanner-image execution, and end-to-end service integration remain pending.

## Phase 6: Graph Paths, SSVC Risk, Deduplication, Remediation & Diffs
Covers T4.1, T4.2, T5.1 (Workstream A), T5.2, T5.3 (Workstream F).

- **Implementation status:** Code, migrations, Temporal wiring and tests are complete. Verified live against the Mode A stack: scoring, trust links in Neo4j, a diff against the previous completed run and a delivered webhook. Dependency-Track fixed-version data and a stronger LLM for the path narrator remain pending (`Changelog.md`).
- **Capabilities:**
  - Neo4j multi-hop attack paths (`Asset → API/Tech → ThirdParty → CVE/Advisory`) with Bayesian path probabilities, trust links, hop limit and cycle removal; Private-VPC LLM path narrator.
  - **SSVC (CISA) tier + Probabilistic Expected Risk** exactly as [`Risk Scoring.md`](Risk%20Scoring.md) v0.3, with a versioned, hashed rules file, BIA input feed, and append-only score records in exact `NUMERIC`.
  - **Deterministic deduplication** by canonical finding key per run, keeping the highest-confidence evidence as primary and recording `duplicate_rate`.
  - **Remediation guidance:** recommended fixed version from Trivy and Dependency-Track, and LLM-drafted compensating controls (schema-validated, marked AI, deterministic fallback).
  - Immutable snapshot diffing and SIEM/Jira/ServiceNow webhook dispatch, including leads and vendor advisories.
- **Acceptance:** AC-5, AC-7, AC-12.
- **Tests:** the full `Risk Scoring.md` §11 list; dedup determinism (input order does not change the result) and `duplicate_rate`; fixed-version selection; compensating-control schema and fallback; diff `ADDED`/`REMOVED`/`MODIFIED`; Cypher syntax validation.
- **As built:** `backend/risk/` (rules, SSVC, CVSS-BE, Expected Risk, attack graph, scoring), `backend/snapshots/` (diff, webhooks), `risk.score` and `snapshots.diff` activities, migration 0005. Details and the deviations from the spec (inventory environment outranks the classifier; two extra non-CVE kinds; failed steps never produce phantom removals; a partial run is never a diff baseline) are in [`Risk Scoring.md`](Risk%20Scoring.md) section 12. Deduplication and remediation drafts were built in Phase 4.

## Phase 7: Baseline vs. AI Evaluation Harness
Covers T8 (Workstream G).

- **Implementation status:** Complete. The benchmark runs offline and deterministically, and its report is persisted and shown in the UI.
- **Capabilities:** labelled simulation dataset with ground truth (applicability, environment, duplicates, injected-change times); rule-based baseline; platform pipeline run offline; metrics report persisted per evaluation run. See [`Evaluation.md`](Evaluation.md).
- **Acceptance:** AC-13.
- **Tests:** each metric against hand-computed fixtures; determinism for a fixed seed; separation of tuning and test splits.
- **As built:** `sim/scripts/generate_eval_dataset.py` (seeded, `--check`), `backend/evaluation/`, migration 0006, `make eval`. The labels are a stated rule, not analyst judgement; see [`Evaluation.md`](Evaluation.md) section 7.

## Phase 8: FastAPI Gateway, Next.js + Sigma.js Dashboard & Hardening
Covers T6 (including T6.4, Workstream H) and RBAC.

- **Implementation status:** Complete for Mode A. The API, the UI and a Playwright suite run against the live stack. Enterprise single sign-on (Mode B) is implemented but unverified against a real identity provider.
- **Capabilities:** `/api/v1` with OIDC/SAML RBAC; Executive Overview (SSVC tier distribution, Expected Risk trends); 6 inventories with SSVC, Expected Risk (integer + raw), License and Malicious-Package badges; Threat & Leak Leads view; Vendor Advisories view; Evaluation Benchmark view; Sigma.js WebGL graph with evidence/confidence drawer; RBI-compliant audit export; analyst actions (lead status, VEX acceptance, remediation status) with audit.
- **Acceptance:** AC-6 plus the UI parts of AC-7 to AC-13; all inside the [`Design.md`](Design.md) system.
- **Tests:** `pnpm lint`, `pnpm tsc --noEmit`, `pnpm build`, `vitest` for badges, formatters and graph transforms; FastAPI RBAC (`401`/`403`) and schema tests; Playwright E2E in the full colleague environment.
- **As built:** `backend/app/` (FastAPI, OIDC bearer validation, RBAC, audit) and `frontend/` (Next.js, Tailwind v4, Sigma.js 3). See [`Architecture.md`](Architecture.md) section 6. `make api`, `make ui`, `make ui-test`.

---

## Workstream → phase map (AU Bank roadmap)

| Workstream | Requirement | Phase(s) |
|---|---|---|
| A | SSVC (CISA) + Probabilistic Expected Risk | 6 (inputs from 4) |
| B | Threat intel & lawful leak monitoring | 5 |
| C | Malicious packages (OSSF, GuardDog) & license risk (Dependency-Track SPDX) | 4 |
| D | Trivy backports & IaC; passive misconfiguration extractor | 4 (Trivy), 5 (extractor) |
| E | CSAF + RSS/status-page vendor advisories, criticality, remediation status | 5 |
| F | Deterministic dedup & remediation guidance | 6 (fixed-version data from 4) |
| G | Baseline vs. AI evaluation harness | 7 |
| H | UI views and docs alignment | 8 (docs in every phase) |
| Guardrails | G1–G7 (`Prd.md` §4) | every phase |

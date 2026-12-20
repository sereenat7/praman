# System Architecture

This document defines **layers, contracts and boundaries**. Physical module and file names are an implementation choice; where a contract is already built, the "as built" location is noted.

## 1. High-Level 6-Layer Data Flow

```text
[L0: Temporal Orchestrator + TARGET_POLICY Gate + Dual-Mode Adapters]
   │
   ├── External Passive (au.bank.in) ──> [L1: BBOT (-rf passive) + URLScan.io + Wayback captures]
   ├── Internal/Cloud (Mode A Sim / Mode B Live) ──> [L1: Syft/cdxgen, Coroot/osquery, cloudlist, Pixie/Hubble, WAF Logs]
   ├── Threat & Leak Intel (Mode A fixtures / Mode B live) ──> [L1: OpenCTI STIX/TAXII, RansomLook, Ransomware.live, TruffleHog --no-verification]
   └── Supply-Chain Intel (Mode A fixtures / Mode B live) ──> [L1: OSSF malicious-packages (OSV), CSAF 2.0/2.1 (gocsaf), vendor RSS/status pages]
   │
   ▼
[L2: Offline Extraction & Hybrid AI]
   ├── Tech (T3.1): wappalyzergo + retire.js + SBOM/eBPF/Cloud Normalizer (Tiered Confidence 0.40–1.00)
   ├── APIs (T2.2): Semgrep + OpenAPI/WSDL/GraphQL Parsers + mitmproxy2swagger + openapi-diff
   ├── Env  (T2.1): Snorkel LFs -> GLiClass/SetFit -> Private-VPC LLM (<0.75 fallback)
   └── Misconfig (T1.4): offline header/DNS rules over cached captures (no requests)
   │
   ▼
[L3: Vulnerability, Supply-Chain & Applicability Engine]
   ├── OWASP Dependency-Track v5.1+ (NVD, OSV, GHSA, CISA/ENISA KEV, EPSS, VEX, SPDX license policies)
   ├── Aqua Trivy (distro backport-aware OS advisories, IaC/container misconfiguration)
   ├── OSSF malicious-packages matcher + optional DataDog GuardDog
   ├── Private-VPC LLM CVE Applicability Judge (applicability probability + justification)
   └── Nuclei (Strictly gated: labbank.local / authorized window ONLY)
   │
   ▼
[L4: Graph, Audit, Dedup & Risk Engine]
   ├── Neo4j (Assets, APIs, Tech, CVEs, ThirdParties, Advisories, Leads, Multi-hop Attack Paths)
   ├── PostgreSQL (Immutable Snapshots, Findings + Dedup, Score Records, Leads, Advisories, Diffs, Evidence Ledger, RBI Audit Log)
   ├── SSVC (CISA) Tier + Probabilistic Expected Risk (Risk Scoring.md v0.3)
   └── Remediation: fixed versions (Trivy + Dependency-Track) + Private-VPC LLM compensating controls
   │
   ▼
[L5: FastAPI + Next.js + Sigma.js WebGL Portal + OIDC/SAML RBAC + SIEM/Jira/ServiceNow]
   └── Evaluation Harness (offline benchmark: baseline vs. platform) feeds the Evaluation Benchmark view
```

## 2. Environment Variables & Dual-Mode Adapters

Every feed is selected by one `*_SOURCE` URI; schemes with a `sim_` prefix are Mode A, all others are Mode B. Any mix works (PRD edge case 5).

| Variable | Mode A Value (Today: `au.bank.in` + Docker Sim) | Mode B Value (Full Banking Mode) |
| :--- | :--- | :--- |
| `TARGET_POLICY_PATH` | `infra/target_policy.yml` (`au.bank.in` passive-only) | `infra/target_policy.yml` (expanded authorized domains/CIDRs) |
| `ASSET_INVENTORY_SOURCE` | `sim_csv://sim/data/cmdb_assets.csv` | `servicenow://...` or `netbox://...` |
| `API_SPEC_SOURCE` | `sim_dir://sim/specs/` (OpenAPI/WSDL/GraphQL) | `kong://...` / `apigee://...` / `git://...` |
| `TRAFFIC_TELEMETRY_SOURCE` | `sim_waf://sim/logs/waf_access.jsonl` | `waf_stream://...` or `pixie://...` / `hubble://...` |
| `SBOM_SOURCE` | `sim_sbom://sim/sboms/` (CycloneDX JSON) | `cicd_webhook://...` (GitLab/Jenkins -> Dependency-Track) |
| `CLOUD_INVENTORY_SOURCE` | `sim_cloud://sim/data/cloudlist.json` | `cloudlist://...` (AWS IRSA / GCP Workload Identity / Azure) |
| `AUTH_SSO_INTEGRATION` | `oidc_mock://http://mock-oidc:8080` | `oidc_enterprise://https://sso.bank.internal` |
| `HOST_INVENTORY_SOURCE` | `sim_osquery://sim/data/osquery_results.log` | `osquery_log:///<osqueryd.results.log>` |
| `RUNTIME_SERVICE_MAP_SOURCE` | `sim_coroot://sim/data/coroot_applications.json` | `coroot://<host>/<applications API>` |
| `CODE_ROUTE_SOURCES` / `SBOM_GENERATION_TARGETS` | `sim/services` / empty | bank source trees / `<image or dir:path>@<application>` |
| `BIA_SOURCE` | seeded BIA fixture under `sim/` (Mission Prevalence, Well-Being, CR/IR/AR per asset) | bank BIA register (e.g. ServiceNow table) |
| `VENDOR_REGISTER_SOURCE` | seeded vendor register under `sim/` (criticality tier, CSAF/RSS/status endpoints) | bank third-party risk register |
| `THREAT_INTEL_SOURCE` | seeded STIX 2.1 bundle under `sim/` | `opencti://<host>` (GraphQL) or `taxii://https://<server>/<collection-objects-endpoint>` |
| `RANSOMWARE_FEED_SOURCE` | seeded claim records under `sim/` | `ransomlook://www.ransomlook.io/api` and/or `ransomware_live://api.ransomware.live` |
| `CODE_LEAK_SOURCE` | `sim_git://` seeded local repository (real TruffleHog binary) | `trufflehog_github://<org or repo list>` (public sources only) |
| `MALICIOUS_PACKAGES_SOURCE` | seeded OSV subset under `sim/` | `ossf_git://github.com/ossf/malicious-packages` (mirrored) |
| `VENDOR_ADVISORY_SOURCE` | seeded CSAF 2.0/2.1 documents, RSS items and status incidents under `sim/` | `csaf://` provider list from the vendor register (+ RSS/status-page JSON URLs) |
| `TRIVY_DB_REPOSITORY` / `TRIVY_OFFLINE` | bundled DB in scanner image | bank OCI mirror; offline scanning |
| `GUARDDOG_ENABLED` | `true` (seeded packages) | optional |
| `RISK_RULES_PATH` | `infra/risk_rules.yml` (SSVC table, τ, hop limit, non-CVE mapping) | same file, bank-approved version |
| `POSTGRES_DSN` | `postgresql+asyncpg://easm:easm@postgres:5432/easm` | Managed Bank PostgreSQL DSN |
| `NEO4J_URI` | `bolt://neo4j:7687` | Managed Bank Neo4j Cluster URI |
| `TEMPORAL_ADDRESS` | `temporal:7233` | Bank Temporal Cluster Address |
| `DEPENDENCY_TRACK_URL` | `http://dtrack-apiserver:8080` | Bank Dependency-Track v5.1+ URL |
| `LLM_BASE_URL` | `http://vllm:8000/v1` | Private-VPC vLLM/Ollama Endpoint |
| `SIEM_WEBHOOK_URL` | `http://sim-webhook:9000/siem` | Bank SIEM / Jira / ServiceNow Endpoint |
| `URLSCAN_API_KEY` / `BBOT_SECRETS_PATH` | optional | optional (higher quotas / more passive sources) |
| `DISCOVERY_ARTIFACT_DIR` | `/var/lib/praman/runs` | shared volume |

Secrets for new feeds (`OPENCTI_API_TOKEN`, `TAXII_API_TOKEN`, `RANSOMWARE_LIVE_API_KEY`, `GITHUB_TOKEN` for public-repo rate limits, `LEAK_FINGERPRINT_SALT`) are `SecretStr` env vars only, never in URIs. Phase 3 details: [`Discovery And Intelligence.md`](Discovery%20And%20Intelligence.md).

## 3. Database Schemas

### 3.1 PostgreSQL (built: migrations `0001`, `0002`)
- `scan_runs` (`id UUID PK`, `target_scope TEXT`, `mode ENUM('A','B')`, `policy_hash TEXT`, `status TEXT`, `started_at TIMESTAMPTZ`, `completed_at TIMESTAMPTZ`, `summary JSONB`)
- `asset_snapshots` (`id UUID PK`, `run_id UUID FK`, `fqdn TEXT`, `ip TEXT`, `asn TEXT`, `environment TEXT`, `env_confidence FLOAT`, `env_tier TEXT`, `is_shadow BOOLEAN`, `attribution_source TEXT`, `attribution_confidence FLOAT`, `internet_facing BOOLEAN`, `infra JSONB`, `evidence JSONB`, `risk_score FLOAT`, `raw_hash TEXT`)
- `api_snapshots` (`id UUID PK`, `run_id UUID FK`, `asset_fqdn TEXT`, `protocol ENUM('REST','SOAP','GraphQL')`, `base_path TEXT`, `version TEXT`, `auth_type TEXT`, `exposure TEXT`, `is_documented BOOLEAN`, `is_shadow BOOLEAN`, `spec_diff JSONB`, `name TEXT`, `confidence FLOAT`, `evidence JSONB`)
- `tech_detections` (`id UUID PK`, `run_id UUID FK`, `asset_fqdn TEXT`, `category TEXT`, `product TEXT`, `version TEXT`, `confidence FLOAT`, `source_layer TEXT`, `evidence JSONB`)
- `cve_findings` (`id UUID PK`, `run_id UUID FK`, `cve_id TEXT`, `product TEXT`, `version TEXT`, `cvss FLOAT`, `epss FLOAT`, `in_kev BOOLEAN`, `applicable BOOLEAN`, `ai_verdict TEXT`, `vex_status TEXT`, `risk_score FLOAT`)
- `snapshot_diffs` (`id UUID PK`, `prev_run_id UUID`, `curr_run_id UUID`, `entity_type TEXT`, `change_type ENUM('ADDED','REMOVED','MODIFIED')`, `summary JSONB`, `created_at TIMESTAMPTZ`)
- `audit_logs` (`id UUID PK`, `actor TEXT`, `role TEXT`, `action TEXT`, `resource TEXT`, `policy_enforced BOOLEAN`, `details JSONB`, `created_at TIMESTAMPTZ`) — append-only, no `UPDATE`/`DELETE` grants.
- Snapshot tables reject `DELETE`/`TRUNCATE`.

### 3.2 PostgreSQL additions for Phases 4–7 (logical contract)
Additive only: no existing column changes type or meaning. Physical table names are fixed by the migrations and recorded here once built.

| Entity | Required content | Notes |
|---|---|---|
| **Finding** (per run) | `kind` (`CVE`, `MALICIOUS_PACKAGE`, `GUARDDOG_HEURISTIC`, `LICENSE_VIOLATION`, `MISCONFIG`, `IAC_MISCONFIG`, `VENDOR_ADVISORY`, `SHADOW_API`, …), `dedup_key`, asset name, component (purl or product@version), identifier (CVE / MAL / check id / advisory id), `primary_source`, `primary_confidence`, `sources[]`, `duplicate_count`, `evidence` (all sources), `fixed_versions`, `recommended_version` | Unique `(run_id, dedup_key)`; one row per finding per run |
| **CVE detail** | existing `cve_findings` plus asset name, purl, CVSS vector(s) and version, KEV source, EPSS date, VEX state and who accepted it, LLM `applicability_probability` and justification, distro-advisory result (`backport_suspected`) | Linked to its Finding |
| **Score record** | every factor of `Risk Scoring.md` §2 and §3 as `NUMERIC` / enums, tier, `expected_risk`, `expected_risk_without_ai`, `shown_risk`, flags, target asset names, attack path (names + evidence), rules version and hash, BIA version, `scored_at` | Append-only; rescoring adds a row |
| **Remediation guidance** | fixed-version source(s), recommended version, compensating controls (LLM JSON, schema-validated) or deterministic fallback, `generated_by` (`llm` / `rule`), model id | Linked to its Finding; marked AI in UI when `llm` |
| **Lead** | `lead_type` (`THREAT_INTEL`, `RANSOMWARE_CLAIM`, `CODE_LEAK`), `status` (`LEAD_UNCORROBORATED` default; `CORROBORATED` / `DISMISSED` by analyst only), source, source URL, `observed_at`, `collected_at`, `confidence`, matched term, redacted excerpt, secret fingerprint (salted hash; never the secret), related asset/vendor names | Status changes are append-only events, audited |
| **Vendor** | vendor name, `criticality_tier` (bank register), CSAF provider / RSS / status endpoints, register version | Mirrors `:ThirdParty` |
| **Vendor advisory** | advisory id, CSAF version (2.0 / 2.1) or feed type, publisher, title, severity, CVEs, affected product tree → technologies, signature/hash verification result, `published_at`, `collected_at` | Immutable per revision |
| **Remediation status event** | advisory or finding, status (`OPEN`, `IN_PROGRESS`, `VENDOR_FIXED`, `MITIGATED`, `RISK_ACCEPTED`, `CLOSED`), actor, note, timestamp | Append-only history; current status = latest event |
| **Evaluation run** | dataset version and seed, rules version, per-system metrics (baseline / platform), confusion matrices, calibration bins, time-to-detect samples | See [`Evaluation.md`](Evaluation.md) |

### 3.3 Deterministic deduplication contract
- **Canonical key** per kind (normalised: lower-cased host, purl without qualifiers, upper-cased identifier):
  - `CVE`: `(asset, component purl or product@version, CVE id)`
  - `MALICIOUS_PACKAGE` / `GUARDDOG_HEURISTIC`: `(asset, purl, MAL id or rule id)`
  - `LICENSE_VIOLATION`: `(asset, purl, policy name)`
  - `MISCONFIG` / `IAC_MISCONFIG`: `(asset or file, check id)`
  - `VENDOR_ADVISORY`: `(vendor, advisory id)`
  - `SHADOW_API`: `(asset, method, path template)`
- **Merge rule:** the primary evidence is the observation with the highest confidence. Ties are broken by a fixed source precedence (SBOM > host inventory > Trivy distro advisory > Dependency-Track > runtime > fingerprint > archive), then by lexical order of the source name, so input order never changes the result. All other observations are kept as secondary evidence.
- **Where:** a single `INSERT … ON CONFLICT (run_id, dedup_key) DO UPDATE` in PostgreSQL, with the merge decided by the deterministic comparison above; no rows are deleted.
- **Metric:** `duplicate_rate = (raw observations − unique findings) / raw observations`, recorded in `scan_runs.summary` per kind and overall.

### 3.4 Neo4j Graph Model
- **Nodes:** `:Asset`, `:IP`, `:ASN`, `:API`, `:Technology` (+ `purl`, `license`, `malicious`), `:CVE`, `:ThirdParty` (+ `criticality_tier`), `:BusinessUnit`, `:Advisory`, `:Lead`
- **Relationships:**
  - `(:Asset)-[:RESOLVES_TO]->(:IP)-[:BELONGS_TO]->(:ASN)`
  - `(:Asset)-[:EXPOSES_API]->(:API)`
  - `(:Asset)-[:RUNS_TECH {confidence, evidence}]->(:Technology)`
  - `(:Technology)-[:HAS_CVE {applicable, vex_status}]->(:CVE)`
  - `(:Asset)-[:DEPENDS_ON {category}]->(:ThirdParty)`
  - `(:ThirdParty)-[:HOSTS_OR_PROVIDES]->(:Technology)`
  - `(:BusinessUnit)-[:OWNS]->(:Asset)`
  - `(:ThirdParty)-[:PUBLISHED]->(:Advisory)-[:AFFECTS {confidence}]->(:Technology)`
  - `(:Advisory)-[:REFERENCES]->(:CVE)`
  - `(:Technology)-[:FLAGGED_MALICIOUS {source, id}]->(:Advisory {kind:'MAL'})`
  - `(:Lead)-[:MENTIONS {confidence}]->(:Asset|:ThirdParty)` — always `status: LEAD_UNCORROBORATED` until an analyst changes it; **excluded from attack-path and scoring queries**
  - `(:Asset)-[:TRUSTS {kind, confidence, evidence}]->(:Asset)` — trust links for the attack graph (`Risk Scoring.md` §4)

## 4. FastAPI Backend Endpoints (`/api/v1`)
- `GET /health` — Liveness & adapter connectivity status (Mode A/B per feed).
- `POST /scans/trigger` (`admin`, `analyst`) — Validates `TARGET_POLICY` and starts Temporal workflow.
- `GET /dashboard/executive` (all roles) — SSVC tier distribution, Expected Risk trends, KEV/EPSS counts, env breakdown, open leads, vendor advisories by criticality, recent diffs.
- `GET /inventories/{type}` (`assets|apis|infra|vulns|third_parties|shadow`) — Paginated, filterable inventory with evidence, confidence, SSVC tier, Expected Risk (integer + raw), license and malicious-package badges.
- `GET /findings/{finding_ref}` (all roles) — Finding detail: evidence (primary + duplicates), score record, remediation guidance. `finding_ref` is the human-readable dedup key, never an internal ID.
- `POST /findings/{finding_ref}/vex` (`analyst`, `admin`) — Human acceptance of a VEX statement (including backport drafts), audited.
- `GET /leads` (all roles) / `POST /leads/{lead_ref}/status` (`analyst`, `admin`) — Threat & leak leads; status changes audited.
- `GET /vendors/advisories` (all roles) / `POST /vendors/advisories/{advisory_ref}/status` (`analyst`, `admin`) — Vendor advisories with criticality and remediation history.
- `GET /graph/attack-paths` (all roles) — Queries Neo4j for WebGL Sigma.js nodes/edges + AI path narrative.
- `POST /classifiers/env/feedback` (`analyst`, `admin`) — Stores human-verified environment labels for SetFit retraining.
- `GET /diffs/{run_ref}` (all roles) — Returns structural snapshot diffs against previous run.
- `GET /evaluation/latest` (all roles) — Latest evaluation benchmark report.
- `GET /audit/logs` (`auditor`, `admin`) — Immutable audit ledger export (JSON/CSV).

## 5. Authentication, Authorization & Security Controls
- **OIDC/SAML RBAC:** FastAPI validates JWT bearer tokens issued by `AUTH_SSO_INTEGRATION` (`admin`, `analyst`, `auditor`).
- **Policy Guardrail:** the policy gate (built: `backend/workers/policy_gate.py`) parses `infra/target_policy.yml` before every outward tool invocation. Any target with `passive_only: true` rejects non-passive BBOT flags and blocks `nuclei` and `http_fetch` with a `PolicyViolationError` logged to `audit_logs`. New tools are added to the same gate:
  - **Threat-intel queries** (OpenCTI, RansomLook, Ransomware.live): allowed only against the configured intel endpoints; the bank domain is sent only as a search term.
  - **TruffleHog:** argv must contain `--no-verification`; sources must be public code hosts (or the Mode A local repository); any verification flag is rejected.
  - **CSAF / RSS / status collection:** only vendor endpoints from the vendor register; never bank hosts.
  - **Trivy / GuardDog / OSSF matching:** operate on SBOMs, images, packages and IaC; Trivy runs with a mirrored or bundled DB, and no scanner targets bank hosts.
  - **Misconfiguration extractor:** pure function over cached captures and DNS data; it has no network client.
- **Secret handling:** leaked secret values are reduced to a detector name, location, redacted preview and salted fingerprint inside the adapter before anything is persisted or logged.
- **VPC Isolation:** All AI inference (`LLM_BASE_URL`) runs strictly inside the private VPC; outbound internet access from AI/DB containers is disabled. Public LLM SaaS hosts are rejected at settings load.


## 6. As built (Phases 6 to 8)

**Tables** (all append-only; UPDATE, DELETE and TRUNCATE are rejected by trigger): `score_records` (every factor `NUMERIC`), `bia_snapshots`, `vex_events`, `finding_status_events`, `webhook_deliveries` (payload hash only), `evaluation_runs`; diffs use the existing `snapshot_diffs`. Migrations `0005_phase6_scoring` and `0006_phase7_evaluation`.

**Workflow:** `... -> vulnerability.scan -> intelligence.collect -> risk.score -> snapshots.diff -> finish_run`. `snapshots.diff` receives the names of failed steps and leaves their entities out. Webhooks (SIEM, optional Jira and ServiceNow) pass `PolicyGate.enforce_webhook`: HTTPS to a configured host, the lab sink over HTTP only, never the bank domain, audited.

**API** (`backend/app/`, `uvicorn app.main:app`): `/healthz` is open; everything under `/api/v1` needs a bearer token validated against the issuer's JWKS (`AUTH_SSO_INTEGRATION`, audience `praman`). Roles come from the `roles` or `groups` claim. Run references are human-readable: `finding_ref` is the dedup key, `lead_ref` is `type::source::hash12`, `advisory_ref` is `vendor::advisory id`, run references are UTC timestamps. No response carries a UUID or a Neo4j element id (checked live).

**UI** (`frontend/`): Next.js App Router, Tailwind v4 tokens from `Design.md`, Sigma.js 3 with Graphology. The browser never holds the token: a same-origin proxy (`/api/v1/*`) adds it from an httpOnly cookie. Mode A signs in through the mock identity provider; Mode B uses the authorization-code flow with PKCE (`AUTH_MODE=oidc`).

**Run:** `make up && make worker-up && make discover-lab`, then `make api`, `make ui`, `make eval`.

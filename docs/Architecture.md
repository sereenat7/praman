# System Architecture

## 1. High-Level 6-Layer Data Flow

```text
[L0: Temporal Orchestrator + TARGET_POLICY Gate + Dual-Mode Adapters]
   │
   ├── External Passive (au.bank.in) ──> [L1: BBOT (-rf passive) + URLScan.io]
   └── Internal/Cloud (Mode A Sim / Mode B Live) ──> [L1: Syft/cdxgen, Coroot/osquery, cloudlist, Pixie/Hubble, WAF Logs]
   │
   ▼
[L2: Offline Extraction & Hybrid AI]
   ├── Tech (T3.1): wappalyzergo + retire.js + SBOM/eBPF/Cloud Normalizer (Tiered Confidence 0.40–1.00)
   ├── APIs (T2.2): Semgrep + OpenAPI/WSDL/GraphQL Parsers + mitmproxy2swagger + openapi-diff
   └── Env  (T2.1): Snorkel LFs -> GLiClass/SetFit -> Private-VPC LLM (<0.75 fallback)
   │
   ▼
[L3: Vulnerability & Applicability Engine]
   ├── OWASP Dependency-Track v5.1+ (NVD, OSV, GHSA, CISA/ENISA KEV, EPSS, VEX)
   ├── Private-VPC LLM CVE Applicability Judge
   └── Nuclei (Strictly gated: labbank.local / authorized window ONLY)
   │
   ▼
[L4: Graph, Audit & Risk Engine]
   ├── Neo4j (Assets, APIs, Tech, CVEs, ThirdParties, Multi-hop Attack Paths)
   ├── PostgreSQL (Immutable Snapshots, Structural Diffs, Evidence Ledger, RBI Audit Log)
   └── Multi-Factor Risk Scorer (0–100)
   │
   ▼
[L5: FastAPI + Next.js + Sigma.js WebGL Portal + OIDC/SAML RBAC + SIEM/Jira/ServiceNow]
```

## 2. Environment Variables & Dual-Mode Adapters

| Variable | Mode A Value (Today: `au.bank.in` + Docker Sim) | Mode B Value (Future: Full Banking Mode) |
| :--- | :--- | :--- |
| `TARGET_POLICY_PATH` | `infra/target_policy.yml` (`au.bank.in` passive-only) | `infra/target_policy.yml` (expanded authorized domains/CIDRs) |
| `ASSET_INVENTORY_SOURCE` | `sim_csv://sim/data/cmdb_assets.csv` | `servicenow://...` or `netbox://...` |
| `API_SPEC_SOURCE` | `sim_dir://sim/specs/` (OpenAPI/WSDL/GraphQL) | `kong://...` / `apigee://...` / `git://...` |
| `TRAFFIC_TELEMETRY_SOURCE` | `sim_waf://sim/logs/waf_access.jsonl` | `waf_stream://...` or `pixie://...` / `hubble://...` |
| `SBOM_SOURCE` | `sim_sbom://sim/sboms/` (CycloneDX JSON) | `cicd_webhook://...` (GitLab/Jenkins -> Dependency-Track) |
| `CLOUD_INVENTORY_SOURCE` | `sim_cloud://sim/data/cloudlist.json` | `cloudlist://...` (AWS IRSA / GCP Workload Identity / Azure) |
| `AUTH_SSO_INTEGRATION` | `oidc_mock://http://mock-oidc:8080` | `oidc_enterprise://https://sso.bank.internal` |
| `POSTGRES_DSN` | `postgresql+asyncpg://easm:easm@postgres:5432/easm` | Managed Bank PostgreSQL DSN |
| `NEO4J_URI` | `bolt://neo4j:7687` | Managed Bank Neo4j Cluster URI |
| `TEMPORAL_ADDRESS` | `temporal:7233` | Bank Temporal Cluster Address |
| `DEPENDENCY_TRACK_URL` | `http://dtrack-apiserver:8080` | Bank Dependency-Track v5.1+ URL |
| `LLM_BASE_URL` | `http://vllm:8000/v1` | Private-VPC vLLM/Ollama Endpoint |
| `SIEM_WEBHOOK_URL` | `http://sim-webhook:9000/siem` | Bank SIEM / Jira / ServiceNow Endpoint |
| `URLSCAN_API_KEY` / `BBOT_SECRETS_PATH` | optional | optional (higher quotas / more passive sources) |
| `HOST_INVENTORY_SOURCE` | `sim_osquery://sim/data/osquery_results.log` | `osquery_log:///<osqueryd.results.log>` |
| `RUNTIME_SERVICE_MAP_SOURCE` | `sim_coroot://sim/data/coroot_applications.json` | `coroot://<host>/<applications API>` |
| `CODE_ROUTE_SOURCES` / `SBOM_GENERATION_TARGETS` | `sim/services` / empty | bank source trees / `<image or dir:path>@<application>` |
| `DISCOVERY_ARTIFACT_DIR` | `/var/lib/praman/runs` | shared volume |

Phase 3 details: [`Discovery And Intelligence.md`](Discovery%20And%20Intelligence.md).

## 3. Database Schemas

### PostgreSQL (Immutable Snapshots, Diffs, Evidence & Audit)
- `scan_runs` (`id UUID PK`, `target_scope TEXT`, `mode ENUM('A','B')`, `policy_hash TEXT`, `status TEXT`, `started_at TIMESTAMPTZ`, `completed_at TIMESTAMPTZ`)
- `asset_snapshots` (`id UUID PK`, `run_id UUID FK`, `fqdn TEXT`, `ip TEXT`, `asn TEXT`, `environment TEXT`, `env_confidence FLOAT`, `env_tier TEXT`, `is_shadow BOOLEAN`, `attribution_source TEXT`, `risk_score FLOAT`, `raw_hash TEXT`)
- `api_snapshots` (`id UUID PK`, `run_id UUID FK`, `asset_fqdn TEXT`, `protocol ENUM('REST','SOAP','GraphQL')`, `base_path TEXT`, `version TEXT`, `auth_type TEXT`, `exposure TEXT`, `is_documented BOOLEAN`, `is_shadow BOOLEAN`, `spec_diff JSONB`)
- `tech_detections` (`id UUID PK`, `run_id UUID FK`, `asset_fqdn TEXT`, `category TEXT`, `product TEXT`, `version TEXT`, `confidence FLOAT`, `source_layer TEXT`, `evidence JSONB`)
- `cve_findings` (`id UUID PK`, `run_id UUID FK`, `cve_id TEXT`, `product TEXT`, `version TEXT`, `cvss FLOAT`, `epss FLOAT`, `in_kev BOOLEAN`, `applicable BOOLEAN`, `ai_verdict TEXT`, `vex_status TEXT`, `risk_score FLOAT`)
- `snapshot_diffs` (`id UUID PK`, `prev_run_id UUID`, `curr_run_id UUID`, `entity_type TEXT`, `change_type ENUM('ADDED','REMOVED','MODIFIED')`, `summary JSONB`, `created_at TIMESTAMPTZ`)
- **Phase 3 additions (migration `0002_phase3_evidence`):** `scan_runs.summary JSONB`; `asset_snapshots.attribution_confidence FLOAT`, `internet_facing BOOLEAN`, `infra JSONB`, `evidence JSONB`; `api_snapshots.name TEXT`, `confidence FLOAT`, `evidence JSONB`.
- `audit_logs` (`id UUID PK`, `actor TEXT`, `role TEXT`, `action TEXT`, `resource TEXT`, `policy_enforced BOOLEAN`, `created_at TIMESTAMPTZ`) — append-only, no `UPDATE`/`DELETE` grants.

### Neo4j Graph Model
- **Nodes:** `:Asset`, `:IP`, `:ASN`, `:API`, `:Technology`, `:CVE`, `:ThirdParty`, `:BusinessUnit`
- **Relationships:**
  - `(:Asset)-[:RESOLVES_TO]->(:IP)-[:BELONGS_TO]->(:ASN)`
  - `(:Asset)-[:EXPOSES_API]->(:API)`
  - `(:Asset)-[:RUNS_TECH {confidence, evidence}]->(:Technology)`
  - `(:Technology)-[:HAS_CVE {applicable, vex_status}]->(:CVE)`
  - `(:Asset)-[:DEPENDS_ON {category}]->(:ThirdParty)`
  - `(:ThirdParty)-[:HOSTS_OR_PROVIDES]->(:Technology)`
  - `(:BusinessUnit)-[:OWNS]->(:Asset)`

## 4. FastAPI Backend Endpoints (`/api/v1`)
- `GET /health` — Liveness & adapter connectivity status (Mode A/B).
- `POST /scans/trigger` (`admin`, `analyst`) — Validates `TARGET_POLICY` and starts Temporal workflow.
- `GET /dashboard/executive` (`all roles`) — Aggregate risk score, KEV/EPSS counts, env breakdown, recent diffs.
- `GET /inventories/{type}` (`assets|apis|infra|vulns|third_parties|shadow`) — Paginated, filterable inventory with evidence & confidence.
- `GET /graph/attack-paths` (`all roles`) — Queries Neo4j for WebGL Sigma.js nodes/edges + AI path narrative.
- `POST /classifiers/env/feedback` (`analyst`, `admin`) — Stores human-verified environment labels for SetFit retraining.
- `GET /diffs/{run_id}` (`all roles`) — Returns structural snapshot diffs against previous run.
- `GET /audit/logs` (`auditor`, `admin`) — Immutable audit ledger export (JSON/CSV).

## 5. Authentication, Authorization & Security Controls
- **OIDC/SAML RBAC:** FastAPI validates JWT bearer tokens issued by `AUTH_SSO_INTEGRATION` (`admin`, `analyst`, `auditor`).
- **Policy Guardrail:** `backend/workers/policy_gate.py` parses `infra/target_policy.yml` before every BBOT/Nuclei invocation. Any target with `passive_only: true` rejects non-passive BBOT flags and blocks `nuclei` and `http_fetch` (praman fetching a page itself; lab-only, Phase 3) execution with a `PolicyViolationError` logged to `audit_logs`.
- **VPC Isolation:** All AI inference (`LLM_BASE_URL`) runs strictly inside the private VPC; outbound internet access from AI/DB containers is disabled.

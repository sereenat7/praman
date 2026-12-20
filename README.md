# Praman

**AI-Powered External Attack Surface, Vulnerability & Third-Party Supply Chain Intelligence Platform (UC4)** for banking.

Praman discovers a bank's external attack surface **100% passively** (`au.bank.in`), correlates it with internal sources (CMDB, API gateways, WAF/eBPF telemetry, SBOMs, cloud inventory, SSO), and backs every finding with evidence and a confidence score.

It runs in two modes, selected purely by environment variables:

| Mode | External | Internal feeds |
|---|---|---|
| **A** (default) | Passive discovery on `au.bank.in` | Docker simulation of a bank (`labbank.local`) |
| **B** | Same | Live bank systems (ServiceNow/NetBox, Kong/Apigee/Git, WAF/Pixie/Hubble, Dependency-Track, cloudlist, enterprise SSO) |

> Specifications: [`docs/Prd.md`](docs/Prd.md), [`docs/Architecture.md`](docs/Architecture.md), [`docs/Phases.md`](docs/Phases.md), [`docs/Testing And Verification.md`](docs/Testing%20And%20Verification.md), [`docs/Design.md`](docs/Design.md). Progress and verification status: [`Changelog.md`](Changelog.md).

---

## Project status

| Phase | Scope | Status |
|---|---|---|
| 1 | Repo foundation, `TARGET_POLICY` gate, Postgres/Neo4j schemas, core Docker infra | ✅ Done, verified live |
| 2 | Dual-Mode adapters (6 sim + 11 live), `labbank.local` simulation stack | ✅ Done (Mode A verified live) |
| 3 | Passive discovery (BBOT, URLScan), tech & API intelligence | ✅ Verified live in Mode A: 8 hosts, 67 technologies, exactly 2 shadow APIs |
| 4 | Environment classification, vulnerability and SBOM intelligence | ✅ Verified live (Trivy, private LLM). Dependency-Track and GuardDog over a real network are pending |
| 5 | Passive misconfigurations, threat/leak leads, vendor advisories | ✅ Verified live against the simulated feeds. OpenCTI and live ransomware feeds are pending |
| 6 | SSVC and Expected Risk, graph paths, diffs, webhooks | ✅ Verified live: scoring, Neo4j trust links, diff, webhook |
| 7 | Rule-based baseline vs. platform evaluation harness | ✅ Done: deterministic, persisted, shown in the UI |
| 8 | FastAPI, dashboard views, Sigma.js graph and RBAC | ✅ Verified live in a real browser (Mode A). Enterprise SSO is unverified |

Run the whole thing: `make up && make worker-up && make llm-up && make llm-pull && make discover-lab`, then `make api` and `make ui` and open <http://127.0.0.1:3000>. `make eval` stores the baseline-vs-platform benchmark. `make ui-test` runs the frontend checks. Details of what was and was not verified are in `Changelog.md`.

---

## Prerequisites

- **macOS, Windows or Linux** with a Docker-compatible runtime and at least **6 GB RAM** allocated. Docker Desktop works, but
  **OrbStack (macOS)** or **Docker Engine inside WSL2 (Windows)** is much faster. See [Fast Local Setup](docs/Fast%20Local%20Setup.md).
- **[uv](https://docs.astral.sh/uv/)**: `brew install uv`. uv installs Python 3.12 and all dependencies itself.
- `make`, `git`, `curl`

> ⚠️ **Do not keep the repo in an iCloud-synced folder** (Desktop or Documents with *Optimize Mac Storage*). iCloud offloads file contents, and Docker then reads mounted files as empty, so containers fail with I/O errors. Use something like `~/Projects/praman`.

---

## Quick start

```bash
git clone https://github.com/sereenat7/praman.git ~/Projects/praman
cd ~/Projects/praman

make setup        # creates infra/.env and installs backend dependencies
```

**If PostgreSQL is already installed on your machine** (it uses port 5432), publish the Docker one on 5433 instead:

```bash
sed -i '' 's/^POSTGRES_HOST_PORT=5432$/POSTGRES_HOST_PORT=5433/' infra/.env   # macOS
# Linux: sed -i 's/^POSTGRES_HOST_PORT=5432$/POSTGRES_HOST_PORT=5433/' infra/.env
```

Then start everything and check it:

```bash
make up           # starts core infra + simulation, waits until healthy, runs migrations
make verify       # lint, unit tests, live integration tests, simulation probes
```

See [Changelog.md](Changelog.md) for the latest verification results and pending environment checks.

---

## Everyday commands

Run `make help` for the full list.

| Command | What it does |
|---|---|
| `make up` | Start core infra + Mode A simulation, wait for health, migrate |
| `make up-fast` | Same, but **without Dependency-Track** (12 containers instead of 22, about 3-4 GB less RAM); pair with `make verify-fast` |
| `make down` | Stop everything (data is kept) |
| `make reset` | Stop and **delete this stack's data** for a fresh start |
| `make ps` | Container status |
| `make logs s=<service>` | Follow one service's logs, e.g. `make logs s=temporal` |
| `make test` | Unit tests only (no Docker needed) |
| `make lint` | ruff + mypy (strict) |
| `make integration` | Live integration tests against the running stack |
| `make sim-check` | Probe the simulated bank, SSO, webhook and all six adapters |
| `make verify` | All of the above |
| `make urls` | Print the web UI links |

---

## Web UIs

| UI | URL | Login |
|---|---|---|
| Temporal (workflow orchestration) | http://127.0.0.1:8088 | none |
| Neo4j Browser (attack-surface graph) | http://127.0.0.1:7474 | `neo4j` / `praman-neo4j` |
| Dependency-Track (SBOM & CVEs) | http://127.0.0.1:8082 | `admin` / `admin`, changed on first login |
| Mock SSO discovery | http://127.0.0.1:8090/labbank/.well-known/openid-configuration | none |
| Webhook sink (received SIEM events) | http://127.0.0.1:9000/received/siem | none |

All ports bind to `127.0.0.1` only. Change them in `infra/.env`.

---

## How to test it by hand

### 1. Neo4j: graph schema
Open the Neo4j Browser and run:
```cypher
SHOW CONSTRAINTS                                   // 8 constraints, one per node type
SHOW INDEXES YIELD name, labelsOrTypes, properties
MATCH (n) RETURN count(n)                          // 0 until discovery runs (Phase 3)
```

### 2. Dependency-Track: real CVEs from a simulated SBOM
1. Log in and go to **Projects → Create Project**. Use name `payments-service`, version `2.3.1`.
2. In the project, go to **Components → Upload BOM** and choose `sim/sboms/payments-service.cdx.json`.
3. **Components** lists 6 libraries. **Audit Vulnerabilities** shows CVE-2021-44228 (Log4Shell) and CVE-2022-22965 (Spring4Shell).

> The first time it starts, Dependency-Track downloads NVD/OSV/GitHub advisory data (30–60 min, internet required). CVEs appear once that finishes. Watch it with `make logs s=dtrack-mirror-service`.

### 3. The simulated bank (`labbank.local`)
```bash
make sim-check
```
- The two **shadow APIs** answer `200`. They exist in the traffic logs but are missing from the API specs, which is what Phase 3 must detect.
- The protected netbanking API answers `401` without a token.

To get a token from the mock SSO (roles: `admin`, `analyst`, `auditor`):

```bash
curl -s -X POST http://127.0.0.1:8090/labbank/token \
  -d grant_type=client_credentials -d client_id=praman -d client_secret=lab -d scope=praman:analyst
```
Paste the `access_token` into a JWT decoder; it contains `"roles": ["analyst"]`.

### 4. Temporal
The `default` namespace is visible with no workflows yet. Scan workflows arrive in Phase 3.

---

## Phase 3: run discovery

```bash
make up            # core infra + simulation (as before)
make scanner-build # build the worker image with every scanner CLI (slow the first time)
make worker-up     # start the Temporal discovery worker
make discover-lab  # discover labbank.local; prints the run summary (expect 2 shadow APIs)
```

Look at the results:

```bash
# Postgres (port from infra/.env): the latest run's shadow APIs
docker compose -f infra/docker-compose.yml exec postgres psql -U easm -d easm -c \
  "SELECT asset_fqdn, base_path, confidence FROM api_snapshots WHERE is_shadow ORDER BY run_id DESC LIMIT 5;"
```
```cypher
// Neo4j Browser (http://127.0.0.1:7474)
MATCH (a:Asset)-[:EXPOSES_API]->(p:API {is_shadow: true}) RETURN a, p
MATCH (a:Asset)-[r:RUNS_TECH]->(t:Technology) RETURN a.fqdn, t.product, t.version, r.confidence LIMIT 25
```

Each run also appears in the Temporal UI (http://127.0.0.1:8088) as `DiscoveryWorkflow`.

**A passive run against the real `au.bank.in`** sends the domain name to third-party datasets (BBOT passive modules, urlscan.io, the Wayback Machine). It never contacts bank hosts beyond DNS, but it is an outward action, so it needs `--confirm`. See [`docs/Discovery And Intelligence.md`](docs/Discovery%20And%20Intelligence.md) §10. Optional API keys: `URLSCAN_API_KEY`, and `BBOT_SECRETS_PATH` (copy of `infra/bbot_secrets.example.yml`).

---

## Configuration: Mode A → Mode B

Every internal feed is chosen by one environment variable. Switching one feed to a live system leaves the others simulated, so a partial migration needs no code changes.

| Feed | Variable | Mode A (default) | Mode B examples |
|---|---|---|---|
| Asset inventory | `ASSET_INVENTORY_SOURCE` | `sim_csv://sim/data/cmdb_assets.csv` | `servicenow://<instance>.service-now.com?table=cmdb_ci_server`, `netbox://netbox.bank.internal` |
| API specs | `API_SPEC_SOURCE` | `sim_dir://sim/specs/` | `kong://kong-admin.bank.internal:8444`, `apigee://projects/<p>/locations/<l>`, `git://git.bank.internal/org/api-specs.git?ref=main` |
| Traffic | `TRAFFIC_TELEMETRY_SOURCE` | `sim_waf://sim/logs/waf_access.jsonl` | `waf_stream://siem.bank.internal/export.ndjson`, `pixie://<cluster-id>`, `hubble://hubble-relay:4245` |
| SBOMs | `SBOM_SOURCE` | `sim_sbom://sim/sboms/` | `cicd_webhook://dtrack.bank.internal` |
| Cloud | `CLOUD_INVENTORY_SOURCE` | `sim_cloud://sim/data/cloudlist.json` | `cloudlist:///etc/praman/cloudlist-providers.yaml` |
| SSO | `AUTH_SSO_INTEGRATION` | `oidc_mock://http://mock-oidc:8080/labbank` | `oidc_enterprise://https://sso.bank.internal/realms/bank` |

**Secrets never go in these URIs.** They come from separate variables: `SERVICENOW_TOKEN`, `NETBOX_TOKEN`, `KONG_ADMIN_TOKEN`, `APIGEE_ACCESS_TOKEN`, `GIT_SPECS_TOKEN`, `WAF_STREAM_TOKEN`, `DTRACK_API_KEY`, `PX_API_KEY`.

- **Bank-internal CA:** set `ADAPTER_CA_BUNDLE`.
- **Field names that differ per bank:** remap them in the URI, e.g. `?map.application=u_app_name`.

---

## Safety rules (enforced in code)

- **Passive only on `au.bank.in`.** `infra/target_policy.yml` and `backend/workers/policy_gate.py` block active BBOT modules, crawling, fuzzing and Nuclei on the bank domain, in Mode A and Mode B alike. Every decision is written to an append-only audit log.
- **Active lab testing only on `labbank.local`** (`172.29.0.0/16`).
- **No public LLM APIs.** `LLM_BASE_URL` must point to a private-VPC endpoint; public AI providers are rejected at startup.
- **Global kill switch:** `PASSIVE_ONLY=true` (the default) forces every target to passive.

---

## Repository layout

```
backend/            Python 3.12: FastAPI app, Temporal workers, adapters, DB layer, tests
  adapters/         Dual-Mode adapter contract, Mode A sim + Mode B live adapters, registry
  workers/          TARGET_POLICY gate, Temporal workflows and activities
  app/              FastAPI gateway: OIDC bearer validation, RBAC, audit, /api/v1
  risk/             SSVC, CVSS-BE, Expected Risk, attack graph, scoring (pure)
  snapshots/        Structural diffs and SIEM/Jira/ServiceNow webhooks
  evaluation/       Baseline-vs-platform benchmark
  db/               SQLAlchemy models, Alembic migrations, Neo4j repository
  tests/unit/       560+ tests, no infrastructure needed
  tests/integration Live tests against the Docker stack
frontend/           Next.js dashboard: Tailwind v4 tokens, Sigma.js WebGL graph, Vitest, Playwright
infra/              docker-compose.yml (Postgres, Neo4j, Temporal, Dependency-Track), target_policy.yml
sim/                Mode A bank simulation: CMDB, specs, WAF logs, SBOMs, mock services, compose overlay
docs/               Product and architecture specifications
Makefile            Developer shortcuts
```

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| Postgres `unhealthy`, logs show `I/O error` on `init-databases.sh` | The repo is in an iCloud-synced folder. Move it, then `make reset && make up`. |
| `port is already allocated` on 5432 | Set `POSTGRES_HOST_PORT=5433` in `infra/.env`. |
| Temporal keeps restarting | `make logs s=temporal`. If the database was created by an older version of the init script, run `make reset && make up`. |
| Dependency-Track shows no CVEs | The vulnerability mirror is still downloading. Wait, or check `make logs s=dtrack-mirror-service`. |
| Changed `infra/postgres/init-databases.sh` but nothing happened | Postgres only runs init scripts on an empty volume. Run `make reset`. |
| Something else | `make ps`, then `make logs s=<service>`. |

> This stack's Docker Compose project is named **`praman-uc4`**. Don't use `--remove-orphans` with another Compose project that shares a name with it.

# Discovery & Intelligence (Phase 3)

> **Covers:** PRD T1.1, T1.2, T1.3, T2.2, T3.1 and acceptance criteria AC-1 / AC-3.
> **Code:** `backend/intel/` (pure parsers and decision logic) and `backend/workers/` (Temporal workflow, activities, worker).
> **Decision record:** [`adr/0002-passive-fingerprinting-from-archives.md`](adr/0002-passive-fingerprinting-from-archives.md).

Every value in this document is tagged with where it comes from:
- **[STANDARD]**: a published standard or tool contract
- **[MEASURED]**: produced by the tool or data itself
- **[JUDGEMENT]**: our own choice, to be calibrated against analyst-confirmed labels in Phase 4

---

## 1. Pipeline

```
DiscoveryWorkflow (Temporal)
  start_run ── scan_runs row (policy hash, mode)
  passive_sources ── BBOT -rf passive --no-deps  +  urlscan.io search        [T1.1]
  collect_captures ─ urlscan.io stored scans / Wayback captures (passive scopes)
                     praman's own fetch only for the lab scope (gated)        [T3.1 input]
  map_assets ─────── infrastructure profiles + shadow-asset attribution       [T1.2, T1.3]
  fingerprint_tech ─ headers, wappalyzergo, retire.js, SBOM, syft/cdxgen,
                     osquery, Coroot, cloudlist, CNAME/ASN/header signatures  [T3.1]
  inventory_apis ─── specs (OpenAPI / wsdl-reader / GraphQL SDL) vs traffic
                     -> mitmproxy2swagger -> openapi-diff ; Semgrep routes   [T2.2]
  finish_run ─────── status + per-step counts in scan_runs.summary
```

- **Failure handling:** a policy violation ends the run `BLOCKED_BY_POLICY` and is never retried. If an analysis step fails after its 4 retries, the remaining steps still run and the run ends `PARTIAL`, with the error recorded.
- **Intermediate data** (host observations, captured pages) goes to `DISCOVERY_ARTIFACT_DIR/<run_id>/`, not into Temporal history. Run ids are checked to be UUIDs before they're used as paths.

## 2. Passive-only guarantees for `au.bank.in` (PRD AC-1)

| Action | Enforcement | Where |
|---|---|---|
| BBOT | `PolicyGate.enforce_bbot` checks the exact argv: `-rf passive`, allow-listed modules only, `--no-deps`, `--strict-scope`. Audited. | `workers/activities_discovery.py` → `workers/policy_gate.py` |
| urlscan.io | `enforce_urlscan(..., SEARCH)`. Submissions (which trigger an active crawl) are refused on passive scopes. | same |
| Fetching pages | `enforce_http_fetch` runs for **every** URL praman requests itself. The new `http_fetch` tool is lab-only; the policy file cannot allow it on `au.bank.in` (it fails to load). | `policy_gate.py`, `infra/target_policy.yml` |
| Archive reads | `archive_get` only talks to `https://urlscan.io` and `https://web.archive.org`, and never follows redirects. | `intel/archives.py` |
| WSDL parsing | `wsdl-reader-cli` uses a local-files-only loader, so remote `<import>`s are refused. | `tools/wsdl-cli/wsdl-reader-cli.php` |
| Fingerprinting | `wappalyzer-cli` and retire.js analyse captured bytes; neither does network I/O. | `tools/wappalyzer-cli/main.go` |

DNS resolution by BBOT is the only traffic that reaches bank-operated infrastructure, and it goes to the bank's public authoritative DNS. That's inherent to passive DNS enumeration.

**The BBOT allowlist must be reconciled with the installed BBOT version** (`make bbot-reconcile`), so that every allow-listed module is one BBOT itself flags `passive`.

## 3. T1.1 Passive discovery

- **BBOT:** `-p subdomain-enum` plus extra passive modules (`asn`, `internetdb`, `dnsbimi`, `dnstlsrpt`, `dnscaa`, `wayback`, `urlscan`, `affiliates`, `azure_tenant`, `azure_realm`, `emailformat`, `github_org`, `code_repository`). Anything not on the policy allowlist is dropped before the gate even sees it.
- **API keys:** come from `BBOT_SECRETS_PATH`. Only credential fields of allow-listed modules are used, and they're redacted in logs.
- **Event types kept:** DNS names (with `dns_children` records), IPs, ASNs, passive open ports, technologies (CPEs), URLs, raw DNS records, Azure tenants, emails, code repositories, findings. One `HostObservation` is built per hostname.
- **urlscan.io search** adds hostnames, historical URLs and TLS metadata (`tlsIssuer`, `tlsValidFrom`, `tlsValidDays`).

## 4. T1.2 Infrastructure

| Signal | Source | Example |
|---|---|---|
| CDN / WAF / cloud from CNAME | Provider service domains **[STANDARD]** | `*.cloudfront.net` → Amazon CloudFront |
| … from ASN organisation | RIR / ASN registry **[MEASURED]** | `AS13335 CLOUDFLARENET` → Cloudflare |
| … from response headers | Vendor header conventions **[STANDARD]** | `cf-ray`, `x-amz-cf-id`, `x-iinfo`, `x-azure-ref` |
| … from cloud inventory | cloudlist (provider API) **[MEASURED]** | AWS account resource with the host's IP |
| DNS security | SPF, DMARC (+ policy), BIMI, TLS-RPT, MTA-STS, CAA, MX on each registered domain | |
| Ports / banners | Passive datasets only (InternetDB etc. via BBOT) | |
| TLS | urlscan.io page TLS fields | |

When several signals disagree, the most direct one wins: cloud inventory, then CNAME, then header, then ASN, then BBOT tag.

## 5. T1.3 Shadow-asset attribution

A **shadow asset** is a host attributed to the bank (confidence ≥ **0.60** [JUDGEMENT]) that isn't in the CMDB. Hosts below the threshold are reported as *candidates*, not as bank-owned.

Signals are combined with noisy-OR, `1 − ∏(1 − wᵢ)`: the same independence rule the risk spec uses. Only the strongest signal of each kind counts, so the inputs stay independent.

| Signal | Weight [JUDGEMENT] | Evidence |
|---|---|---|
| Subdomain of a bank-registered domain | 0.95 | DNS delegation |
| Same Azure AD tenant ID | 0.90 | BBOT `azure_tenant` |
| Certificate SANs shared with a CMDB asset | 0.85 | urlscan.io TLS / cert data |
| Reverse-WHOIS registrant = bank | 0.80 | BBOT `viewdns` |
| IP or /24 shared with CMDB assets | 0.60 | DNS + CMDB |
| BBOT `affiliates` relation | 0.50 | BBOT |
| Page-structure similarity ≥ 0.70 to a bank page | 0.60 × similarity | Captured DOMs (4-token shingle Jaccard) |
| Named in bank email or code repositories | 0.30 | BBOT `emailformat`, `github_org` |

An affiliate link alone (0.50) is a candidate. With one more signal it crosses 0.60.

## 6. T3.1 Technology detection: deterministic confidence (0.40–1.00)

| Source layer | Confidence | Tag | Why |
|---|---|---|---|
| `sbom` (CI CycloneDX, syft, cdxgen) | 1.00 | [MEASURED] | The build's own dependency list |
| `host_inventory` (osquery) | 0.98 | [MEASURED] | Package database on the host |
| `runtime_ebpf` (Coroot) | 0.95 | [JUDGEMENT] | Observed running, product inferred |
| `cloud_inventory` (cloudlist) | 0.95 | [MEASURED] | Provider API |
| `http_header_versioned` | 0.90 | [JUDGEMENT] | Headers can be spoofed or stale |
| `dns_cname` | 0.90 | [JUDGEMENT] | CNAME into a provider's namespace |
| `asn_registry` | 0.85 | [JUDGEMENT] | Provider-owned IP space, service inferred |
| `js_library_content` (retire.js body/hash) | 0.85 | [JUDGEMENT] | Content signature |
| `wappalyzer_live` (lab only) | 0.80 | [JUDGEMENT] | Pattern match on a fresh response |
| `wappalyzer_archived` | 0.75 | [JUDGEMENT] | Pattern match on a third-party capture |
| `js_library_uri` (retire.js filename) | 0.70 | [JUDGEMENT] | Version only in the URL |
| `passive_banner` | 0.60 | [JUDGEMENT] | Dataset may be weeks old |

- **Old captures:** captures older than 180 days lose 0.15 [JUDGEMENT]. The result is always clamped to 0.40–1.00.
- **Merging:** detections of the same (host, product, version) are merged. Confidence is the strongest witness's; all evidence is kept; `source_layer` lists every layer that saw it (e.g. `http_header_versioned+passive_banner`).
- **retire.js advisories** are stored as a `vulnerable_hint` for Phase 4 CVE mapping. They're never a verdict.
- **The table version** (`CONFIDENCE_TABLE_VERSION`) is stored in every run's summary.

## 7. T2.2 API inventory and shadow APIs

1. **Documented operations:** OpenAPI paths × methods (under the spec's base path), WSDL operations (`wsdl-reader-cli`), GraphQL root fields (`graphql-core`).
2. **Observed operations:**
   - Dropped: WAF-blocked requests and malformed or traversal paths (`..`, `%2e`, `//`).
   - Identifier-like segments become `{id}`: numbers, UUIDs, long hex, tokens with ≥ 3 digits.
   - Requests are aggregated with their status codes and authentication presence.
3. **Successful requests** are written to a HAR file. `mitmproxy2swagger`, seeded with the templates so it needs no manual editing, produces the observed OpenAPI document.
4. `openapi-diff documented observed --json` lists runtime-only endpoints.
5. **The shadow-API rule** (the same rule as `sim/scripts/generate_waf_logs.py`): at least one 2xx response, **and** no documented operation matches structurally, **and** openapi-diff agrees.
   - Confidence 0.90, or 0.97 when Semgrep also finds the route in source code [JUDGEMENT].
   - Evidence: request ids, statuses, the openapi-diff report, and the code location.

**AC-3:** the simulation produces exactly 2 shadow APIs: `POST /payments/v2/internal/refund-override` and `GET /payments/v2/debug/ledger/{id}`. This is verified in three places:
- the unit tests (classification);
- the activity tests (the full pipeline with emulated CLIs);
- `tests/integration/test_discovery_lab.py` (live stack, pending).

## 8. Storage

| Table / graph | Phase 3 content |
|---|---|
| `scan_runs.summary` | Per-step counts, notes, errors, confidence table version |
| `asset_snapshots` | One row per discovered host, plus CMDB assets not seen externally: `is_shadow`, `attribution_source`, `attribution_confidence`, `internet_facing`, `infra` (IPs/ASN/CDN/WAF/cloud/DNS security/TLS), `evidence` |
| `tech_detections` | Merged findings with `confidence`, `source_layer` and `evidence` (+ `vulnerable_hint`) |
| `api_snapshots` | Documented APIs and shadow endpoints with `name`, `confidence` and `evidence` |
| Neo4j | `:Asset` (+ cdn/waf/cloud/dns_security/tls), `:IP`, `:ASN`, `:Technology`, `:API` (`is_shadow`), `:BusinessUnit` |

Only human-readable names (FQDNs, API names, products, paths) appear in evidence. Internal ids never do.

## 9. Configuration (new in Phase 3)

| Variable | Mode A | Mode B |
|---|---|---|
| `URLSCAN_API_KEY` | optional | optional (higher quota) |
| `BBOT_SECRETS_PATH` | optional (keyless modules still run) | mounted secrets file |
| `DISCOVERY_ARTIFACT_DIR` | `var/runs` (`/var/lib/praman/runs` in the image) | shared volume if several workers run |
| `HOST_INVENTORY_SOURCE` | `sim_osquery://sim/data/osquery_results.log` | `osquery_log:///<path to osqueryd.results.log>` |
| `RUNTIME_SERVICE_MAP_SOURCE` | `sim_coroot://sim/data/coroot_applications.json` | `coroot://<host>/<applications API path>` + `COROOT_API_KEY` |
| `CODE_ROUTE_SOURCES` | `sim/services` | bank source checkouts (absolute paths) |
| `SBOM_GENERATION_TARGETS` | empty | `<image-ref or dir:path>@<application>,…` |
| `MAX_CAPTURE_HOSTS` | 50 | sized to quota |
| `SCANNER_TOOL_TIMEOUT_SECONDS` | 3600 | |

## 10. Running it

```bash
make up            # core infra + simulation
make scanner-build # build the worker image with every CLI (slow the first time)
make worker-up     # start the Temporal worker
make discover-lab  # Mode A discovery of labbank.local; prints the run summary
make bbot-reconcile
```

A passive run against a real domain sends that domain's name to third-party datasets (BBOT passive modules, urlscan.io, the Wayback Machine). That makes it an outward action, so it requires an explicit flag:

```bash
docker compose -f infra/docker-compose.yml -f sim/docker-compose.sim.yml --profile worker \
  exec praman-worker python -m workers.start_scan --domain au.bank.in --confirm
```

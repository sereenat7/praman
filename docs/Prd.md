# Product Requirements Document (PRD)

## 1. Problem Statement
Financial institutions face an expanding, fragmented external attack surface (`au.bank.in`, shadow portals, undocumented APIs, legacy integrations) combined with deep third-party software and SaaS supply-chain dependencies. Existing scanners either trigger intrusive active probes unacceptable on production banking infrastructure, drown security teams in unverified CVE noise behind WAFs/CDNs, or fail to connect external exposure to internal ownership and multi-hop supply-chain blast radius.

This platform delivers an **AI-Powered External Attack Surface, Vulnerability, and Third-Party Supply Chain Intelligence Platform** that operates **100% passively** on production bank domains (`au.bank.in`), pairs external intelligence with Dual-Mode internal/simulated adapters (Mode A today -> Mode B Full Banking Mode with zero code rewrites), and provides verifiable evidence and confidence scores on every finding.

## 2. Target User Personas
1. **CISO / Executive Leadership (`auditor` / `executive` role):** Needs high-level risk posture, KEV/EPSS-weighted exposure trends, third-party concentration risk, and RBI-compliant historical auditability.
2. **External Attack Surface & AppSec Analyst (`analyst` role):** Needs complete asset/API/tech inventories, shadow-asset attribution, undocumented API diffs, CVE applicability verdicts, and multi-hop supply-chain attack paths.
3. **Platform / DevSecOps Administrator (`admin` role):** Manages `TARGET_POLICY` guardrails, Dual-Mode adapter bindings, Temporal scan schedules, RBAC roles, and SIEM/Jira/ServiceNow integrations.

## 3. Functional Requirements & User Stories

### T1: External Asset Discovery & Shadow Attribution
- **T1.1 (Subdomain, DNS, Cert, Historical & Portal Discovery):** As an analyst, I want passive discovery of subdomains, DNS records, TLS certificates, historical URLs, and portals for `au.bank.in` without sending active attack traffic.
- **T1.2 (Infrastructure & Edge Mapping):** As an analyst, I want every discovered domain mapped to IPs, ASNs, cloud providers, exposed ports/banners (via passive feeds), TLS metadata, CDN/WAF providers, and DNS security records (BIMI/TLS-RPT/SPF/DMARC).
- **T1.3 (AI/ML Shadow Asset Attribution):** As an analyst, I want uncatalogued/shadow assets correlated to the bank via WHOIS, certificate SANs, affiliate/subsidiary links, tenant IDs, and DOM similarity, with an attribution confidence score.

### T2: Environment Classification & API Intelligence
- **T2.1 (Environment Classification):** As an analyst, I want every asset classified into `Prod`, `UAT`, `QA`, `Dev`, `Test`, `Sandbox`, or `Unclassified (Low Confidence)` using a 3-tier hybrid AI pipeline (Snorkel LFs -> GLiClass/SetFit -> Private-VPC LLM) even when only sparse external DNS/TLS data exists.
- **T2.2 (API Inventory & Shadow API Detection):** As an analyst, I want a unified inventory of REST, SOAP, and GraphQL APIs including versions, documentation status, authentication mechanisms, exposure level, and undocumented/shadow APIs detected by diffing documented specs against runtime traffic/logs.

### T3: Technology Detection & AI-Driven Vulnerability Triage
- **T3.1 (Full-Stack Tech Detection):** As an analyst, I want detection of edge servers, WAFs, CDNs, frontend frameworks, CMS, backend languages/runtimes, OS, databases, and cloud services, each backed by raw evidence and deterministic confidence (`0.40–1.00`).
- **T3.2 (CVE Mapping):** As an analyst, I want detected technologies and SBOMs mapped automatically to CVEs enriched with CVSS, FIRST EPSS probability, CISA/ENISA KEV status, and version-range diffs.
- **T3.3 (AI CVE Applicability & False-Positive Reduction):** As an analyst, I want a Private-VPC LLM judge to assess whether a mapped CVE is actually applicable/exploitable given WAF rules, auth gates, reachability, and VEX context, suppressing non-applicable noise with written justification.

### T4: Third-Party Discovery & Supply-Chain Attack Paths
- **T4.1 (Third-Party Ecosystem Discovery):** As an analyst, I want automatic discovery of third-party cloud, CDN, payment, CRM, HR, analytics, external API, and open-source dependencies across web DOM/CSP, SBOMs, and cloud inventories.
- **T4.2 (Multi-Hop Attack-Path Tracing):** As an analyst, I want Neo4j graph traversal and plain-language AI explanations tracing how an external asset connects through APIs, technologies, and third-party vendors to critical CVEs.

### T5: Risk Prioritization & Continuous Monitoring
- **T5.1 (Multi-Factor Risk Prioritization):** As an analyst, I want a composite risk score (`0–100`) combining CVSS, EPSS, KEV, internet exposure, environment criticality, and Neo4j blast radius. Formula, weights, floors, rounding and edge cases: [`Risk Scoring.md`](Risk%20Scoring.md) (decision record: [`adr/0001-composite-risk-score.md`](adr/0001-composite-risk-score.md)).
- **T5.2 (Continuous Monitoring & Historical Diffing):** As an administrator, I want scheduled Temporal runs that store immutable PostgreSQL snapshots and emit structural diffs (new assets, ports, APIs, CVEs, third-party changes) to SIEM/Jira/ServiceNow.

### T6: Centralised Banking Dashboard & Evidence Ledger
- **T6.1 (Executive Overview & 6 Inventories):** As a user, I want an Executive Overview plus 6 dedicated, filterable, exportable inventories: Assets, APIs, Infrastructure, Vulnerabilities, Third Parties, and Shadow Assets.
- **T6.2 (Interactive Attack-Surface Graph):** As an analyst, I want a GPU-accelerated WebGL graph (Sigma.js) to explore, filter, and trace attack paths across thousands of nodes smoothly.
- **T6.3 (Evidence & Confidence on Every Finding):** As an auditor, I want every finding to display its raw artifact evidence (HTTP header, DNS record, SBOM path, eBPF trace, or banner) and numeric confidence score.

## 4. Non-Goals / Out-of-Scope
- **Intrusive Active Exploitation or Production Fuzzing:** Never run active brute-forcing, credential stuffing, or active `nuclei`/crawling against `au.bank.in`.
- **External SaaS LLM Data Egress:** Never call public third-party LLM APIs with bank findings.
- **Automated Remediation / Auto-Patching:** The platform creates tickets/alerts in Jira/ServiceNow/SIEM; it does not modify production bank servers or firewalls.

## 5. Edge Cases
1. **Sparse DNS-Only Assets:** Subdomains with no HTTP response or banner must not be forced into `Prod`/`Dev`; the classifier must assign `Unclassified (Low Confidence)` (`<0.75`).
2. **WAF/CDN Masking:** When `au.bank.in` sits behind a WAF/CDN, external tech detection records edge/frontend tech with `Medium` confidence while internal OS/DB layers are populated via Mode A Docker Sim or Mode B SBOM/eBPF/osquery adapters with `High` confidence.
3. **Cold-Start Environment Classification:** Before 10–50 human-labeled samples exist per environment class, GLiClass zero-shot handles Tier 2; once threshold is reached, training promotes SetFit automatically.
4. **Target Policy Violation Attempt:** Any workflow attempting to run an `active` or `loud` BBOT/Nuclei module against a `PASSIVE_ONLY=true` target must abort immediately and log a security audit event.
5. **Mode A -> Mode B Partial Migration:** Switching one adapter (e.g., `API_SPEC_SOURCE`) to Mode B while others remain in Mode A must work seamlessly without breaking ingestion or graph linking.

## 6. Acceptance Criteria
- **AC-1 (Policy Enforcement):** Zero outbound active HTTP/port-scan packets leave the runner toward `au.bank.in` during any Temporal workflow; unit & integration tests verify `TARGET_POLICY` blocks active modules.
- **AC-2 (All 18 UC4 Bullets Covered):** Every capability in T1–T6 runs end-to-end in Mode A (`au.bank.in` passive + `labbank.local` sim) and accepts Mode B adapter overrides via env vars alone.
- **AC-3 (API Shadow Detection):** Uploading/seeding an OpenAPI/WSDL/GraphQL spec plus synthetic WAF/eBPF traffic containing 2 undocumented endpoints produces exactly 2 `SHADOW_API` findings via `openapi-diff` + `mitmproxy2swagger`.
- **AC-4 (CVE Applicability & VEX):** Dependency-Track v5.1+ ingests a CycloneDX SBOM, enriches CVEs with EPSS/KEV, and the Private-VPC LLM Judge outputs structured applicability verdicts with justification.
- **AC-5 (Immutable Audit & Diffing):** Running two consecutive snapshots with a simulated new subdomain and new CVE produces an exact structural diff record in PostgreSQL and triggers a webhook payload.
- **AC-6 (WebGL Graph & RBAC):** Unauthenticated requests to `/api/v1/*` return `401`; `auditor` role cannot trigger scans (`403`); Sigma.js renders graph nodes/edges from Neo4j with clickable evidence drawers.

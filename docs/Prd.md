# Product Requirements Document (PRD)

## 1. Problem Statement
Financial institutions face an expanding, fragmented external attack surface (`au.bank.in`, shadow portals, undocumented APIs, legacy integrations) combined with deep third-party software and SaaS supply-chain dependencies. Existing scanners either trigger intrusive active probes unacceptable on production banking infrastructure, drown security teams in unverified CVE noise behind WAFs/CDNs, or fail to connect external exposure to internal ownership and multi-hop supply-chain blast radius.

This platform delivers an **AI-Powered External Attack Surface, Vulnerability, and Third-Party Supply Chain Intelligence Platform** that operates **100% passively** on production bank domains (`au.bank.in`), pairs external intelligence with Dual-Mode internal/simulated adapters (Mode A today -> Mode B Full Banking Mode with zero code rewrites), and provides verifiable evidence and confidence scores on every finding.

## 2. Target User Personas
1. **CISO / Executive Leadership (`auditor` / `executive` role):** Needs high-level risk posture, SSVC tier distribution, KEV/EPSS-weighted exposure trends, third-party concentration risk, and RBI-compliant historical auditability.
2. **External Attack Surface & AppSec Analyst (`analyst` role):** Needs complete asset/API/tech inventories, shadow-asset attribution, undocumented API diffs, CVE applicability verdicts, threat/leak leads to triage, and multi-hop supply-chain attack paths.
3. **Third-Party Risk Manager (`analyst` role, vendor scope):** Needs vendor security advisories linked to the bank's dependencies, vendor business criticality, and remediation status per vendor.
4. **Platform / DevSecOps Administrator (`admin` role):** Manages `TARGET_POLICY` guardrails, Dual-Mode adapter bindings, Temporal scan schedules, RBAC roles, license policies, and SIEM/Jira/ServiceNow integrations.

## 3. Functional Requirements & User Stories

Each requirement maps to a roadmap workstream (**A–H**) where the AU Bank Hackathon Product Roadmap extended it. Implementation is free to choose module and file layout; the contracts are in [`Architecture.md`](Architecture.md) and the acceptance criteria below.

### T1: External Asset Discovery & Shadow Attribution
- **T1.1 (Subdomain, DNS, Cert, Historical & Portal Discovery):** As an analyst, I want passive discovery of subdomains, DNS records, TLS certificates, historical URLs, and portals for `au.bank.in` without sending active attack traffic.
- **T1.2 (Infrastructure & Edge Mapping):** As an analyst, I want every discovered domain mapped to IPs, ASNs, cloud providers, exposed ports/banners (via passive feeds), TLS metadata, CDN/WAF providers, and DNS security records (BIMI/TLS-RPT/SPF/DMARC).
- **T1.3 (AI/ML Shadow Asset Attribution):** As an analyst, I want uncatalogued/shadow assets correlated to the bank via WHOIS, certificate SANs, affiliate/subsidiary links, tenant IDs, and DOM similarity, with an attribution confidence score.
- **T1.4 (Passive Misconfiguration Extraction — Workstream D):** As an analyst, I want misconfigurations detected **offline from already-cached HTTP captures and DNS data only**: missing/weak HSTS, missing/unsafe CSP, missing X-Frame-Options (and no CSP `frame-ancestors`), missing/permissive SPF, missing DMARC or `p=none`, and exposed `.git`/`.env` **only when a third-party archive capture already shows it**. Each finding carries the capture source, capture date and confidence.

### T2: Environment Classification & API Intelligence
- **T2.1 (Environment Classification):** As an analyst, I want every asset classified into `Prod`, `UAT`, `QA`, `Dev`, `Test`, `Sandbox`, or `Unclassified (Low Confidence)` using a 3-tier hybrid AI pipeline (Snorkel LFs -> GLiClass/SetFit -> Private-VPC LLM) even when only sparse external DNS/TLS data exists.
- **T2.2 (API Inventory & Shadow API Detection):** As an analyst, I want a unified inventory of REST, SOAP, and GraphQL APIs including versions, documentation status, authentication mechanisms, exposure level, and undocumented/shadow APIs detected by diffing documented specs against runtime traffic/logs.

### T3: Technology Detection & AI-Driven Vulnerability Triage
- **T3.1 (Full-Stack Tech Detection):** As an analyst, I want detection of edge servers, WAFs, CDNs, frontend frameworks, CMS, backend languages/runtimes, OS, databases, and cloud services, each backed by raw evidence and deterministic confidence (`0.40–1.00`).
- **T3.2 (CVE Mapping):** As an analyst, I want detected technologies and SBOMs mapped automatically to CVEs enriched with CVSS, FIRST EPSS probability, CISA/ENISA KEV status, and version-range diffs.
- **T3.3 (AI CVE Applicability & False-Positive Reduction):** As an analyst, I want a Private-VPC LLM judge to assess whether a mapped CVE is actually applicable/exploitable given WAF rules, auth gates, reachability, and VEX context, producing an applicability probability with written justification. Only a human-accepted VEX statement suppresses a finding.
- **T3.4 (OS Backport-Aware CVEs & IaC/Container Misconfiguration — Workstream D):** As an analyst, I want Aqua Trivy to evaluate OS packages against **vendor (distro) advisories that account for backported fixes**, and to check IaC and container definitions for misconfigurations, so that banner-version false positives are flagged for VEX review instead of inflating the queue.

### T4: Third-Party Discovery & Supply-Chain Attack Paths
- **T4.1 (Third-Party Ecosystem Discovery):** As an analyst, I want automatic discovery of third-party cloud, CDN, payment, CRM, HR, analytics, external API, and open-source dependencies across web DOM/CSP, SBOMs, and cloud inventories.
- **T4.2 (Multi-Hop Attack-Path Tracing):** As an analyst, I want Neo4j graph traversal and plain-language AI explanations tracing how an external asset connects through APIs, technologies, and third-party vendors to critical CVEs.
- **T4.3 (Malicious Packages & License Risk — Workstream C):** As an analyst, I want SBOM components checked against **OSSF malicious-packages** (OSV format), optionally scanned with **DataDog GuardDog** (PyPI, npm, Go, Rust/crates, GitHub Actions), and evaluated against **OWASP Dependency-Track SPDX license policies**, with malicious-package and license badges on every affected component.
- **T4.4 (Third-Party Vendor Security Advisories — Workstream E):** As a third-party risk manager, I want **CSAF 2.0/2.1** advisories (collected with `gocsaf/csaf`) plus vendor RSS/Atom feeds and status pages linked to vendor nodes in Neo4j, with each vendor's business criticality and the remediation status of every advisory that affects the bank tracked over time.

### T5: Risk Prioritization & Continuous Monitoring
- **T5.1 (Standards-Based Risk Prioritization — Workstream A):** As an analyst, I want every finding to carry a **CISA SSVC tier** (`Act`, `Attend`, `Track*`, `Track`) and a **Probabilistic Expected Risk** `R = 100 × P_threat × P_reach × (CVSS-BE/10) × B_blast`, stored exactly in PostgreSQL and shown as a rounded integer plus the raw value. Specification: [`Risk Scoring.md`](Risk%20Scoring.md) v0.3; decision record: [`adr/0003-ssvc-cisa-and-expected-risk.md`](adr/0003-ssvc-cisa-and-expected-risk.md). No heuristic weighted sums.
- **T5.2 (Continuous Monitoring & Historical Diffing):** As an administrator, I want scheduled Temporal runs that store immutable PostgreSQL snapshots and emit structural diffs (new assets, ports, APIs, CVEs, third-party changes, new leads, new vendor advisories) to SIEM/Jira/ServiceNow.
- **T5.3 (Deduplication & Actionable Remediation — Workstream F):** As an analyst, I want findings reported by several sources merged **deterministically** into one finding that keeps the highest-confidence evidence as primary and retains all other evidence, with the run's `duplicate_rate` recorded. Every finding should carry remediation guidance: fixed versions from Trivy and Dependency-Track, and compensating controls drafted by the Private-VPC LLM (clearly marked as AI-generated, never auto-applied).

### T6: Centralised Banking Dashboard & Evidence Ledger
- **T6.1 (Executive Overview & Inventories):** As a user, I want an Executive Overview plus 6 dedicated, filterable, exportable inventories: Assets, APIs, Infrastructure, Vulnerabilities, Third Parties, and Shadow Assets.
- **T6.2 (Interactive Attack-Surface Graph):** As an analyst, I want a GPU-accelerated WebGL graph (Sigma.js) to explore, filter, and trace attack paths across thousands of nodes smoothly.
- **T6.3 (Evidence & Confidence on Every Finding):** As an auditor, I want every finding to display its raw artifact evidence (HTTP header, DNS record, SBOM path, eBPF trace, archive capture, advisory, or banner) and numeric confidence score.
- **T6.4 (Roadmap Views — Workstream H):** As a user, I want, inside the existing design system: SSVC tier badges and Expected Risk (integer + raw) on every scored finding; License and Malicious-Package badges on components; a **Threat & Leak Leads** view; a **Vendor Advisories** view; and an **Evaluation Benchmark** view.

### T7: Threat Intelligence & Lawful Leak Monitoring (Workstream B)
- **T7.1 (Threat-Intel Ingestion):** As an analyst, I want threat intelligence about the bank's domains, technologies and vendors ingested from **OpenCTI** (STIX 2.1 / TAXII 2.1) in Mode B, and from seeded STIX fixtures in Mode A.
- **T7.2 (Ransomware Leak-Site Monitoring):** As an analyst, I want public ransomware-claim aggregators (**RansomLook**, **Ransomware.live** public APIs) checked for mentions of the bank, its subsidiaries and its third-party vendors.
- **T7.3 (Public Source Leak Detection):** As an analyst, I want **TruffleHog** (run with `--no-verification`) to scan public code sources for secrets in content that mentions `au.bank.in`.
- **T7.4 (Lead Handling):** Every match is a **lead** tagged `LEAD_UNCORROBORATED` with source, source URL, observed and collected timestamps, and confidence. Only an analyst can mark a lead Corroborated or Dismissed; a corroborated lead becomes a finding of the matching type.

### T8: Baseline vs. AI Evaluation Harness (Workstream G)
- **T8.1:** As a CISO, I want a reproducible benchmark that compares a **Rule-Based Baseline** (raw CVSS threshold + regex environment rules) against **the platform** (SSVC + CVSS-BE × EPSS Expected Risk + hybrid AI classifier) on a labelled simulation dataset. It reports Precision, Recall, F1, FP reduction %, Duplicate Rate, Evidence Coverage %, Confidence Calibration and Freshness/Time-to-Detect. Specification: [`Evaluation.md`](Evaluation.md).

## 4. Guardrails (apply to every workstream)
- **G1 Passive-only on `au.bank.in`:** No active probes, crawls, fuzzing, port scans, or page fetches by praman against `au.bank.in` in either mode. New tools (threat-intel clients, TruffleHog, Trivy, GuardDog, CSAF collector, misconfiguration extractor) are admitted by the `TARGET_POLICY` gate only in their passive form. The misconfiguration extractor reads cached data only and **never requests** `/.git` or `/.env`.
- **G2 Private-VPC LLM only:** Every LLM call (environment fallback, CVE judge, path narrator, compensating controls) goes to `LLM_BASE_URL` inside the private VPC; public LLM SaaS hosts are rejected at configuration load.
- **G3 Lawful leak monitoring:** Never attempt to authenticate with, test, or verify leaked credentials (TruffleHog verification is disabled and the gate rejects any invocation without `--no-verification`). Never access criminal systems, onion services or leak sites directly; use only lawful public aggregator APIs and the bank's own threat-intel platform. Raw secret values are never stored or displayed: only detector name, location, a redacted preview and a salted fingerprint.
- **G4 Only humans suppress:** LLM verdicts are evidence and may discount the Expected Risk number (flagged); they never change the SSVC tier and never suppress. Suppression needs a human-accepted VEX statement.
- **G5 Leads are not findings:** `LEAD_UNCORROBORATED` items never raise SSVC Exploitation, never get a risk score, and are labelled as uncorroborated everywhere they appear.
- **G6 No internal IDs in UI/exports:** Human-readable names, evidence and confidence (`0.00–1.00`) only.
- **G7 Evidence and confidence on everything:** Every finding, lead and advisory link carries its source, timestamp and confidence.

## 5. Non-Goals / Out-of-Scope
- **Intrusive Active Exploitation or Production Fuzzing:** Never run active brute-forcing, credential stuffing, or active `nuclei`/crawling against `au.bank.in`.
- **External SaaS LLM Data Egress:** Never call public third-party LLM APIs with bank findings.
- **Automated Remediation / Auto-Patching:** The platform creates tickets/alerts in Jira/ServiceNow/SIEM and drafts guidance; it does not modify production bank servers, packages or firewalls.
- **Dark-web crawling or credential validation:** Out of scope by design (G3).

## 6. Edge Cases
1. **Sparse DNS-Only Assets:** Subdomains with no HTTP response or banner must not be forced into `Prod`/`Dev`; the classifier must assign `Unclassified (Low Confidence)` (`<0.75`).
2. **WAF/CDN Masking:** When `au.bank.in` sits behind a WAF/CDN, external tech detection records edge/frontend tech with `Medium` confidence while internal OS/DB layers are populated via Mode A Docker Sim or Mode B SBOM/eBPF/osquery adapters with `High` confidence.
3. **Cold-Start Environment Classification:** Before 10–50 human-labeled samples exist per environment class, GLiClass zero-shot handles Tier 2; once threshold is reached, training promotes SetFit automatically.
4. **Target Policy Violation Attempt:** Any workflow attempting to run an `active` or `loud` BBOT/Nuclei module, a page fetch, a TruffleHog run with verification enabled, or any new tool outside its passive form against a `PASSIVE_ONLY=true` target must abort immediately and log a security audit event.
5. **Mode A -> Mode B Partial Migration:** Switching one adapter (e.g., `THREAT_INTEL_SOURCE`) to Mode B while others remain in Mode A must work seamlessly without breaking ingestion or graph linking.
6. **Distro Backports:** A banner or package version that looks vulnerable but is fixed by a distro backport is flagged `backport_suspected` with a VEX draft; the score changes only when an analyst accepts it.
7. **Stale Archive Captures:** A misconfiguration seen only in an old capture keeps its capture date and loses confidence per the confidence table; it is never re-checked live on `au.bank.in`.
8. **Name Collisions in Leak Monitoring:** A leak-site post naming a similarly named but unrelated organisation stays a low-confidence lead; matching rules prefer exact registered domains over name similarity.
9. **Same Issue From Many Sources:** SBOM, Trivy, Dependency-Track and fingerprinting reporting the same CVE on the same component produce one finding with all evidence retained.

## 7. Acceptance Criteria
- **AC-1 (Policy Enforcement):** Zero outbound active HTTP/port-scan packets leave the runner toward `au.bank.in` during any Temporal workflow; unit & integration tests verify `TARGET_POLICY` blocks active modules and every new tool's non-passive form.
- **AC-2 (Coverage):** Every capability in T1–T8 runs end-to-end in Mode A (`au.bank.in` passive + `labbank.local` sim + seeded fixtures) and accepts Mode B adapter overrides via env vars alone.
- **AC-3 (API Shadow Detection):** Seeded specs plus synthetic WAF/eBPF traffic containing 2 undocumented endpoints produce exactly 2 `SHADOW_API` findings via `openapi-diff` + `mitmproxy2swagger`.
- **AC-4 (CVE Applicability & VEX):** Dependency-Track v5.1+ ingests a CycloneDX SBOM, enriches CVEs with EPSS/KEV, and the Private-VPC LLM Judge outputs schema-valid applicability verdicts with justification and probability.
- **AC-5 (Immutable Audit & Diffing):** Two consecutive snapshots with a simulated new subdomain, new CVE, new lead and new vendor advisory produce an exact structural diff record in PostgreSQL and trigger a webhook payload.
- **AC-6 (WebGL Graph & RBAC):** Unauthenticated requests to `/api/v1/*` return `401`; `auditor` cannot trigger scans or change lead/VEX status (`403`); Sigma.js renders graph nodes/edges from Neo4j with clickable evidence drawers.
- **AC-7 (SSVC & Expected Risk):** All 36 CISA SSVC cells and every worked example in `Risk Scoring.md` §8 reproduce exactly; Expected Risk round-trips through PostgreSQL `NUMERIC` without loss; the UI shows the rounded integer and the raw value.
- **AC-8 (Threat & Leak Leads):** Seeded Mode A fixtures (STIX bundle, ransomware-claim records, a public repository with a planted fake secret mentioning `au.bank.in`) produce leads that are all `LEAD_UNCORROBORATED`, carry source/timestamp/confidence, never contain a raw secret, and never affect any score. The gate rejects TruffleHog without `--no-verification`.
- **AC-9 (Malicious Packages & Licenses):** A seeded SBOM containing one OSSF-listed malicious package and one component under a denied SPDX license produces exactly one malicious-package finding and one Dependency-Track license policy violation, both badged in the UI.
- **AC-10 (Backports & Misconfigurations):** Trivy marks a seeded backport-fixed OS package `backport_suspected` (not a plain CVE hit) and reports seeded IaC misconfigurations. The passive extractor reports every seeded header/DNS misconfiguration from cached data with zero requests to the target.
- **AC-11 (Vendor Advisories):** Seeded CSAF 2.0 and 2.1 documents and an RSS item are linked to the right vendor nodes and affected technologies in Neo4j, carry vendor criticality, and support remediation-status transitions with history.
- **AC-12 (Deduplication & Remediation):** The same CVE on the same component from three sources yields one finding whose primary evidence is the highest-confidence source; the run reports the correct `duplicate_rate`; the finding shows the fixed version and LLM-drafted compensating controls (schema-validated, marked AI).
- **AC-13 (Evaluation Benchmark):** The harness runs offline on the labelled simulation dataset, is deterministic for a fixed seed, and reports all eight metrics for both the baseline and the platform. The report is persisted and shown in the Evaluation Benchmark view.

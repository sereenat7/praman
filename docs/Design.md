# UI/UX Design System & Visual Architecture (`docs/design.md`)

## 1. Design Philosophy: "Obsidian Banking SOC"
Enterprise banking security platforms must balance **high-density technical telemetry** (attack graphs, CVEs, API diffs, raw evidence) with **executive clarity and auditability**.
- **Dark-First SOC Workspace + Light Executive Mode:** Analysts work in a low-glare **Obsidian Slate** dark theme by default, while executives and auditors can toggle to a crisp **Alabaster Light** theme via semantic CSS tokens (`color-scheme: light dark` and `light-dark()`).
- **No Pure Black (`#000000`) or Pure White (`#FFFFFF`) Text:** Pure black causes optical halation and eye strain against bright text. Base canvases use deep slate (`#0B0F19`), and primary text uses `#F8FAFC` (soft off-white).
- **Elevation via Luminance Stepping (Not Drop Shadows):** In dark mode, drop shadows vanish into the canvas. Depth is communicated by stepping surface luminance `+5%` to `+8%` per elevation tier, paired with `1px solid rgba(255, 255, 255, 0.08)` hairline borders.
- **Color-Blind Safe & WCAG AA Compliant:** Every severity, environment, and confidence badge pairs color with an explicit text label and icon—never color alone.

---

## 2. Semantic Color Tokens (Dark & Light Themes)

### Surface & Text Hierarchy
| Semantic Token | Dark Mode (Default) | Light Mode (Executive/Print) | Usage |
| :--- | :--- | :--- | :--- |
| `--bg-canvas` | `#0B0F19` | `#F8FAFC` | Main app background & Sigma.js graph canvas |
| `--bg-surface` | `#161B26` | `#FFFFFF` | Cards, navigation rail, inventory tables |
| `--bg-elevated` | `#232A3B` | `#F1F5F9` | Modals, dropdowns, Evidence & Confidence Drawer |
| `--border-subtle` | `rgba(255, 255, 255, 0.08)` | `rgba(15, 23, 42, 0.10)` | Card & table hairlines |
| `--text-primary` | `#F8FAFC` | `#0F172A` | Headings, primary asset/API names |
| `--text-secondary` | `#94A3B8` | `#475569` | Metadata labels, table headers, subtitles |
| `--text-muted` | `#64748B` | `#94A3B8` | Timestamps, disabled states, placeholders |

### Brand, Telemetry & AI Accents (Luminance-Calibrated)
| Semantic Token | Hex (Dark) | Hex (Light) | Role |
| :--- | :--- | :--- | :--- |
| `--accent-primary` | `#4A9EFF` | `#2563EB` | Primary actions, active nav, selected graph node |
| `--accent-telemetry` | `#22D3EE` | `#0891B2` | Passive discovery streams, live diffs, Mode A/B indicator |
| `--accent-ai` | `#A78BFA` | `#7C3AED` | AI/ML inferences (Hybrid Env Classifier, LLM CVE Judge, Path Narrator) |

### Severity & Status Scale
| Semantic Token | Hex (Dark) | Hex (Light) | Meaning |
| :--- | :--- | :--- | :--- |
| `--sev-critical` | `#F43F5E` | `#E11D48` | SSVC **Act**, CISA KEV active, Shadow Prod API, malicious package |
| `--sev-high` | `#FB923C` | `#EA580C` | SSVC **Attend**, exploitable high-EPSS CVE |
| `--sev-medium` | `#FACC15` | `#CA8A04` | SSVC **Track\***, unverified/moderate exposure |
| `--sev-low` | `#38BDF8` | `#0284C7` | SSVC **Track**, informational finding |
| `--status-safe` | `#10B981` | `#059669` | Healthy, VEX `Not Affected` (Suppressed) / `Fixed` (Resolved), `PASSIVE_ONLY=true` Policy Lock |
| `--status-lead` | `#94A3B8` | `#64748B` | `LEAD_UNCORROBORATED` (dashed outline, never a severity colour) |

Severity colour follows the **SSVC tier**, not the Expected Risk number ([`Risk Scoring.md`](Risk%20Scoring.md) §3.3). Expected Risk is shown beside the tier as the rounded integer plus the raw value.

### Badges (always colour + icon + text label)
| Badge | Content | Token |
|---|---|---|
| SSVC tier | `Act` / `Attend` / `Track*` / `Track`, or `Suppressed` / `Resolved` | `--sev-*` / `--status-safe` |
| Expected Risk | `25` with `raw 25.000000` in muted monospace; a `0` always carries its reason (`no Prod reach`, `Suppressed`, `Resolved`) | `--text-primary` / `--text-muted` |
| AI-discounted | `AI ×0.20` chip next to Expected Risk when `ai_discounted`; tooltip shows the undiscounted value | `--accent-ai` |
| Malicious package | `Malicious · OSSF MAL-…` or `Heuristic · GuardDog` | `--sev-critical` / `--sev-high` |
| License | SPDX id plus policy result (`Denied`, `Review`, `Allowed`) | `--sev-high` / `--sev-medium` / `--text-secondary` |
| Backport suspected | `Backport? · VEX draft` | `--accent-telemetry` |
| Lead | `Uncorroborated lead` with source and timestamp | `--status-lead` |
| AI-generated guidance | `AI draft` on compensating controls | `--accent-ai` |

---

## 3. Typography & Numeric Discipline
- **Primary UI Font:** `Inter` (weights `400`, `500`, `600`, `700`) for crisp legibility at dense table sizes (`13px` table cells, `14px` body, `20px–24px` page titles).
- **Technical Monospace:** `JetBrains Mono` for FQDNs (`au.bank.in`), IPv4/IPv6, ASNs, CVE IDs, API routes (`/api/v1/...`), and JSON evidence payloads.
- **Tabular Numbers (`font-variant-numeric: tabular-nums`):** Mandatory on all CVSS, EPSS, Risk Scores (`0–100`), and Confidence Scores (`0.00–1.00`) so table columns align cleanly.

---

## 4. Layout & Navigation Architecture
1. **Top Policy & Mode Bar (Fixed `48px`):**
   - Left: Platform title + **Policy Lock Pill** (`au.bank.in • PASSIVE_ONLY=true` in `--status-safe`).
   - Center: **Mode Badge** (`Mode A: Public + Sim` or `Mode B: Full Banking Mode`) + quick adapter status popover.
   - Right: Global Search (`Cmd/Ctrl+K`), Theme Toggle (Dark/Light), User RBAC Role Pill (`admin` / `analyst` / `auditor`).
2. **Left Collapsible Rail (`220px`):**
   - `Executive Overview`
   - `Attack Surface Graph` (Sigma.js WebGL)
   - **6 Core Inventories (T6.1):** `Assets`, `APIs`, `Infrastructure`, `Vulnerabilities`, `Third Parties`, `Shadow Assets`
   - `Threat & Leak Leads` (T7): table of leads with source, observed/collected timestamps, confidence and status. Every row shows the `Uncorroborated lead` badge until an analyst corroborates or dismisses it; secrets appear only as redacted previews.
   - `Vendor Advisories` (T4.4): advisories grouped by vendor, sorted by vendor criticality tier, then advisory severity, with affected technologies, linked CVEs and the remediation-status history.
   - `Snapshot Diffs` (T5.2)
   - `Evaluation Benchmark` (T8): side-by-side Baseline vs. Platform metric cards (Precision, Recall, F1, FP reduction %, Duplicate Rate, Evidence Coverage %, Brier/ECE with a reliability chart, Time-to-Detect median/p90), with dataset version, seed and rules version in the header.
   - `Audit & Policy Logs` (RBI Compliance)
4. **Finding detail in the drawer** additionally shows: SSVC decision-point values and their sources, Expected Risk factors (`P_threat`, `P_reach`, `CVSS-BE`, `B_blast`) with the raw and rounded result, primary vs. duplicate evidence, and remediation guidance (recommended fixed version, and compensating controls with the `AI draft` badge).
3. **Slide-Over Evidence & Confidence Drawer (`440px` right panel):**
   - Opens on any table row or graph node click without losing page context.
   - Displays: **Confidence Meter (`0.00–1.00`)**, **Source Layer Badge** (`BBOT Passive` / `Syft SBOM` / `eBPF` / `AI Inference` in `--accent-ai`), **Raw Artifact Evidence** (syntax-highlighted HTTP header, DNS record, SBOM path, or banner), and **AI Justification** (for CVE applicability or environment classification).

---

## 5. Sigma.js WebGL Attack-Surface Graph Encoding
To keep thousands of Neo4j nodes readable and GPU-smooth:
- **Node Color & Shape Coding:**
  - `:Asset` (Prod/Shadow) — `#4A9EFF` (Blue) / `#F43F5E` ring if Shadow
  - `:API` — `#22D3EE` (Cyan); dashed/glowing halo if `is_shadow=true`
  - `:Technology` — `#94A3B8` (Slate)
  - `:ThirdParty` — `#A78BFA` (Violet)
  - `:CVE` — Colored by `--sev-*` scale; pulsing outer ring if `in_kev=true`
- **Node Size:** Scaled logarithmically by Multi-Factor Risk Score (`0–100`).
- **Interactive Controls:** Filter by Environment (`Prod`, `UAT`, `Dev`, `Unclassified`), toggle `KEV Only`, `Highlight Shortest Attack Path` (dims unrelated nodes to `15%` opacity and illuminates the Neo4j path in `--sev-critical`), and export graph snapshot as PNG/JSON.

---

## 6. Tailwind CSS v4 / CSS Token Setup (`frontend/src/styles/tokens.css`)
Implement all colors above as CSS custom properties under `:root` (dark default) and `[data-theme="light"]`, mapped directly into Tailwind theme variables so every component inherits consistent contrast, elevation, and semantic badges automatically.

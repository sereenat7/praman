# Risk Scoring: SSVC (CISA) Tier + Probabilistic Expected Risk — Specification v0.3

> **Status:** Adopted for implementation (replaces v0.2). Bank-supplied inputs (BIA, vendor criticality) and the remaining **[JUDGEMENT]** constants still need risk-committee sign-off before go-live.
> **Implements:** PRD T5.1 · **Decision record:** [`adr/0003-ssvc-cisa-and-expected-risk.md`](adr/0003-ssvc-cisa-and-expected-risk.md) (supersedes [`adr/0001`](adr/0001-composite-risk-score.md)) · **Background research and citations:** [`Risk Scoring Research.md`](Risk%20Scoring%20Research.md)
> **What changed from v0.2:** the SSVC *Deployer* tree (Defer/Scheduled/Out-of-Cycle/Immediate) and the category-band 0–100 score are replaced by the **CISA SSVC tree (Track, Track\*, Attend, Act)** paired with a **Probabilistic Expected Risk** number. The v0.2 attack-graph model is kept and now feeds exposure and blast radius.

Each constant is tagged with where it comes from:
- **[STANDARD]**: a published standard or paper
- **[MEASURED]**: computed from data praman collects
- **[BANK]**: supplied by the bank's business impact analysis (BIA) or third-party risk register
- **[JUDGEMENT]**: our own choice, calibrated by the evaluation harness (§9)

---

## 1. Two outputs, two jobs

| Output | Job | Driven by |
|---|---|---|
| **SSVC tier** (`Act`, `Attend`, `Track*`, `Track`) | *How urgently* must the bank act? Decides queue order and routing. | CISA SSVC decision tree (CERT/CC `cisa_coordinator_2_0_3`) [STANDARD] |
| **Expected Risk** `R ∈ [0, 100]` | *How much harm* is expected, as a reproducible number. Orders findings inside a tier and feeds trends. | Product of calibrated probabilities, CVSS-BE severity and measured blast radius |

The tier never uses the LLM. The Expected Risk number may be discounted by the LLM applicability factor, but every discount is flagged and the undiscounted value is stored beside it (§5).

## 2. Expected Risk

```
R(f) = 100 × P_threat(v) × P_reach(f) × (CVSS_BE(f) / 10) × B_blast(f)
```

| Factor | Definition | Missing / invalid | Tag |
|---|---|---|---|
| `P_threat(v)` | `1.0` if `v` is on CISA KEV or the ENISA exploited-vulnerabilities list; otherwise the FIRST EPSS probability (published precision kept) | No EPSS yet → `1.0`, flag `epss_missing` | STANDARD |
| `P_reach(f)` | `E(a) × A(f)`; **`0.0` when a human-accepted VEX statement says `not_affected`** (and `fixed` → Resolved, §5) | — | STANDARD + MEASURED |
| `E(a)` exposure | `1.0` when discovery evidence shows the asset is internet-facing (SSVC *Open*). Otherwise the attack-graph probability that an attacker reaches `a` from any internet-facing entry (§4) | Unknown exposure → `1.0` (SSVC "assume open"), flag `exposure_unknown` | STANDARD + MEASURED |
| `A(f)` AI applicability | Private-VPC LLM CVE Applicability Judge's `applicability_probability ∈ [0,1]` (schema-validated) | No verdict → `1.0` | MEASURED |
| `CVSS_BE(f)` | **CVSS v4.0 Base + Environmental** score (FIRST nomenclature "CVSS-BE"). Environmental Security Requirements `CR/IR/AR` come from the asset's BIA; Modified Base metrics are set only from verified evidence (e.g. a verified WAF virtual patch) | Only v3.1 vector → v3.1 Environmental score, flag `cvss_v3_fallback`. Only a base number → base, flag `cvss_env_missing`. Nothing → `10.0`, flag `cvss_missing` | STANDARD + BANK |
| `B_blast(f)` | `|{Prod assets t : t = a or P_path(f,t) ≥ τ}| / |{Prod assets in scope}|` computed over Neo4j | No Prod assets classified → `1.0`, flag `prod_inventory_empty` | MEASURED |

**Reading R.** `R` is an absolute expected-harm figure, not a rank, so it moves only when that finding's own evidence changes. Because `B_blast` is a *ratio of the Prod estate*, `R` is small in large estates and exactly `0` when no path to production is measured. **`R = 0` from `B_blast = 0` means "no measured Prod reach", not "safe"**: it is flagged `no_prod_reach` and the SSVC tier still applies.

**"Prod" membership.** An asset counts as Prod when the environment classifier says `Prod`, or when classifier confidence is `< 0.60` and `Prod` is one of its top two labels (worst case) [JUDGEMENT].

## 3. SSVC tier (CISA)

### 3.1 Decision points

| Decision point | Values | How praman sets it | Missing → |
|---|---|---|---|
| Exploitation (`ssvc:E:1.1.0`) | None / Public PoC / Active | **Active:** on CISA KEV or ENISA exploited list, or exploitation reported in a vendor CSAF advisory, or a *corroborated* threat-intel report. **Public PoC:** exploit references (Exploit-DB, Metasploit, GHSA/NVD references tagged *Exploit*). Else None. **An uncorroborated lead (`LEAD_UNCORROBORATED`) never raises Exploitation.** | Active (worst case, by analogy with CVSS v4.0 "Exploit Maturity not defined → Attacked") |
| Automatable (`ssvc:A:2.0.0`) | No / Yes | CVSS v4.0 supplemental `AU` if the CNA provides it; otherwise Yes when `AV:N`, `AC:L`, `PR:N` and `UI:N` (kill-chain steps 1–4 automatable) | Yes |
| Technical Impact (`ssvc:TI:1.0.0`) | Partial / Total | Total when the vector gives full confidentiality, integrity and availability impact on the vulnerable system (v4.0 `VC:H/VI:H/VA:H`; v3.1 `C:H/I:H/A:H`); else Partial | Total |
| Mission & Well-Being (`ssvc:MWI:1.0.0`) | Low / Medium / High | From the most critical asset in `T(f) = {a} ∪ {t : P_path(f,t) ≥ τ}`: Mission Prevalence (Minimal / Support / Essential) and Public Well-Being Impact (Minimal / Material / Irreversible) from the BIA | High, flag `bia_missing` |

**Mission & Well-Being rule** [STANDARD]: **High** if Mission Prevalence is Essential **or** Well-Being is Irreversible; **Low** if both are Minimal; otherwise **Medium**.

### 3.2 CISA decision table (`cisa_coordinator_2_0_3`, 36 rows) [STANDARD]

Cells give the tier for Mission & Well-Being **Low / Medium / High**.

| Exploitation | Automatable | Technical Impact | Low | Medium | High |
|---|---|---|---|---|---|
| None | No | Partial | Track | Track | Track |
| None | No | Total | Track | Track | Track\* |
| None | Yes | Partial | Track | Track | Attend |
| None | Yes | Total | Track | Track | Attend |
| Public PoC | No | Partial | Track | Track | Track\* |
| Public PoC | No | Total | Track | Track\* | Attend |
| Public PoC | Yes | Partial | Track | Track | Attend |
| Public PoC | Yes | Total | Track | Track\* | Attend |
| Active | No | Partial | Track | Track | Attend |
| Active | No | Total | Track | Attend | Act |
| Active | Yes | Partial | Attend | Attend | Act |
| Active | Yes | Total | Attend | Act | Act |

The table is stored in the versioned rules file and loaded from there; tests check every one of the 36 cells against the CERT/CC CSV. A bank customisation (for example, a financial-harm dimension) is a recorded **[BANK]** change with its own rules version.

### 3.3 Presentation

| Tier | Severity token (`Design.md`) | Meaning (CISA) |
|---|---|---|
| Act | `--sev-critical` | Act as soon as possible; leadership informed |
| Attend | `--sev-high` | Attend sooner than standard update cycles |
| Track\* | `--sev-medium` | Track, with closer monitoring for changes |
| Track | `--sev-low` | Remediate within standard update cycles |

**Sort order:** tier (Act > Attend > Track\* > Track), then raw `R` descending, then KEV, then EPSS. Suppressed and Resolved findings sort last and are shown with their status instead of a tier.

## 4. Attack graph (exposure and blast radius)

Unchanged from v0.2, now feeding `E(a)`, `T(f)` and `B_blast`:
- Bayesian attack graph after Frigault, Wang, Singhal & Jajodia (2008): exploit nodes carry `P_threat`; AND = all preconditions; OR = any enabling edge.
- **Trust links** (shared credentials, SSO/IdP, parent-domain cookies, wildcard certificates or shared keys, shared databases, shared CI/CD or signing keys, network reachability into a more critical zone) are deterministic edges; uncertain evidence gives `P = c(edge)` from the evidence ledger.
- Internet-facing assets have the entry condition TRUE.
- Exact inference; for independent paths `AND = ∏ pᵢ`, `OR = 1 − ∏(1 − pᵢ)`.
- Hop limit **6** [JUDGEMENT]; cycles removed; reachability threshold **τ = 0.10** [JUDGEMENT].
- In Mode A, or with missing telemetry, the graph is incomplete: `P_path` and `B_blast` are lower bounds and labelled so.

## 5. Applicability, VEX and the LLM

| Situation | Effect on tier | Effect on R |
|---|---|---|
| No verdict, or Affected | Normal | Normal (`A = 1.0`) |
| LLM judge gives `applicability_probability < 1.0`, not confirmed by a human | **None** | Discounted by `A(f)`; flag `ai_discounted`; `R_without_ai` stored and shown in the evidence drawer |
| Human-accepted VEX `not_affected` (analyst-confirmed Dependency-Track analysis, or a supplier VEX/CSAF statement accepted by an analyst) | Shown as **Suppressed** | `P_reach = 0` → `R = 0` |
| Human-accepted VEX `fixed` | Shown as **Resolved** | `R = 0` |
| OS package where a distro advisory (Trivy, backport-aware) says the installed build is fixed | None until accepted | Unchanged; flag `backport_suspected` and a VEX draft is queued for analyst acceptance |

Only a human removes a finding. The LLM informs and may discount the number; it never changes the tier and never suppresses.

## 6. Findings without a CVE

These use a per-type mapping in the rules file (all **[JUDGEMENT]** until calibrated):

| Finding type | P_threat | Exploitation | Automatable | Technical Impact | CVSS_BE proxy |
|---|---|---|---|---|---|
| Malicious package (OSSF `MAL-*` match) | 1.0 | Active | Yes | Total | 10.0 |
| GuardDog heuristic hit (unconfirmed) | rule confidence | Public PoC | Yes | Partial | 7.0 |
| Exposed `.git` / `.env` seen in an archive capture | 1.0 | Public PoC | Yes | Total | 9.0 |
| Missing DMARC / SPF `+all` | 1.0 | Public PoC | Yes | Partial | 5.0 |
| Missing HSTS / CSP / X-Frame-Options | 1.0 | None | No | Partial | 4.0 |
| License policy violation | — | not scored as risk; routed to legal/OSPO as a policy finding | | | |
| Threat or leak lead (`LEAD_UNCORROBORATED`) | — | **not scored** until a human corroborates it; it then becomes a finding of the matching type | | | |
| Vendor advisory without CVE | per advisory severity | from the advisory | from the advisory | from the advisory | advisory CVSS, else 10.0 |

## 7. Precision, rounding and storage

| Stage | Rule |
|---|---|
| Inputs | Never rounded. EPSS keeps published precision; CVSS keeps one decimal. Parsed from source strings. |
| Arithmetic | `decimal.Decimal` throughout; no binary floats in scoring. |
| Storage | Raw `R`, `R_without_ai` and every factor stored as PostgreSQL `NUMERIC` (exact, unconstrained scale), with CHECKs `0 ≤ R ≤ 100` and probabilities in `[0,1]`. |
| Display | **Rounded integer** `RoundupInt(R)` (CVSS v3.1 Appendix A Roundup method, integer precision: smallest integer ≥ R, computed in integer arithmetic) **plus the raw value** (e.g. `25 · raw 25.000000`). `R = 0` shows `0` with its reason (Suppressed, Resolved or no Prod reach). |
| Confidence values | Two decimals (`0.00–1.00`). |
| Trend change | Reported when the tier changes, or raw `R` moves by `≥ 1.0` [JUDGEMENT]. |

Each scoring result is an append-only record holding: all factor values and their sources; SSVC decision-point values and their sources; `T(f)` target asset names and the attack path (**human-readable names and evidence, never internal IDs**); tier; `R`, `R_without_ai`, shown integer; flags; rules version and hash; BIA version. When EPSS, KEV, VEX or the BIA change, current findings are rescored as a new record; earlier snapshots keep their original inputs.

## 8. Worked examples

Assumptions: 20 Prod assets in scope; netbanking and payments are BIA *Essential*; dev assets are *Minimal / Minimal*; CVE-2021-44228 vector `AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H` (CVSS-BE 10.0 with `CR/IR/AR = High`).

| # | Case | SSVC inputs (E, A, TI, MWI) | Tier | Factors | R | Shown |
|---|---|---|---|---|---|---|
| A | Log4Shell (KEV) on prod netbanking, internet-facing, reaches 5 of 20 Prod assets | Active, Yes, Total, High | **Act** | 1 × 1 × 1.0 × 0.25 | 25 | **25** · raw 25.000000 |
| B | As A; LLM says `applicability_probability = 0.20`, unconfirmed | as A | **Act** | 1 × 0.20 × 1.0 × 0.25 | 5 | **5** · raw 5.000000, *ai_discounted* (R without AI 25) |
| C | As A; analyst-accepted VEX `not_affected` | — | Suppressed | P_reach = 0 | 0 | **0 Suppressed** |
| D | CVSS 9.8, EPSS 0.00200, no PoC, prod netbanking internet-facing, 5/20 reach | None, Yes, Total, High | **Attend** | 0.002 × 1 × 0.98 × 0.25 | 0.049 | **1** · raw 0.049000 |
| E | KEV CVE on internet-facing dev host, no path to Prod | Active, Yes, Total, Low | **Attend** | 1 × 1 × 1.0 × 0 | 0 | **0** · *no_prod_reach* |
| F | As E, but dev shares DB credentials with prod payments (evidence confidence 0.6 ≥ τ) | Active, Yes, Total, High (payments) | **Act** | 1 × 1 × 1.0 × 1/20 | 5 | **5** · raw 5.000000 |

Example F is the "low-criticality environment with production reach" case: the trust link lifts both the tier (via `T(f)`) and `R` (via `B_blast`) without any hand-set factor.

## 9. Calibration

The evaluation harness ([`Evaluation.md`](Evaluation.md)) compares this model with the rule-based baseline on a labelled simulation dataset and reports precision, recall, F1, false-positive reduction, duplicate rate, evidence coverage, confidence calibration and time-to-detect. τ, the hop limit, the "Prod membership" rule and the §6 mapping are tuned there before sign-off; every tuning is a new rules version.

## 10. Edge cases

| Case | Handling |
|---|---|
| NVD and CNA vectors disagree | Use the vector giving the worse Automatable / Technical Impact; store both |
| Rejected CVE | Removed from scoring, removal audited |
| Disputed CVE | Kept and flagged |
| Invalid inputs (NaN, EPSS outside [0,1], negative confidence, malformed vector) | **Rejected with an error**, never clamped silently |
| Same CVE on many assets | Scored per asset |
| Same CVE from SBOM, Trivy and fingerprinting | One finding after deduplication (see `Architecture.md` §3.3); evidence from all sources kept |
| Unverified WAF in front | No change; only a verified virtual patch modifies CVSS-BE Modified Base metrics |
| Server renamed to lower its score | Impact comes from the BIA and evidence, not the name; changes audited |
| Third-party SaaS | Scored the same; routed to vendor risk management with the vendor's criticality |

## 11. Required tests

- **SSVC:** all 36 CISA cells match the CERT/CC CSV; Mission & Well-Being rule on all 9 combinations; uncorroborated leads never set Active; missing inputs take the worst case.
- **Expected Risk:** every row of §8; KEV → `P_threat = 1.0`; VEX `not_affected` → `R = 0`; `B_blast` numerator/denominator, zero-Prod-estate flag; `ai_discounted` with `R_without_ai` stored.
- **CVSS-BE:** v4.0 Environmental scores match the FIRST reference calculator for a fixed vector set; v3.1 fallback flagged.
- **Attack graph:** Frigault example (A = B = 0.3, C = 0.4) gives P(C) = 0.204; AND/OR semantics; cycles removed; hop limit respected.
- **Precision:** Decimal-only arithmetic; `RoundupInt` (0.049 → 1, 25.0 → 25, 81.40001 → 82); NUMERIC round-trip through PostgreSQL is exact.
- **Determinism:** same inputs, rules version and BIA version → identical record.
- **Ordering:** KEV + internet + prod (A) sorts above the same CVE on isolated dev (E).


## 12. As built (Phase 6)

Code: `backend/risk/` (pure), `backend/snapshots/`, `backend/db/risk_repo.py`, `backend/workers/activities_risk.py`. Rules: [`infra/risk_rules.yml`](../infra/risk_rules.yml) (`RISK_RULES_PATH`), versioned and SHA-256 hashed; every score record stores both.

- **SSVC table:** the 36 cells are checked against the CERT/CC `cisa_coordinator_2_0_3.csv` in the unit tests (fixture with attribution).
- **CVSS-BE:** computed with the open-source `cvss` library (reference FIRST formulas) for v4.0 and v3.x; results are converted to `Decimal` through their string form. The asset's BIA `CR/IR/AR` are appended to the base vector as Environmental Security Requirements.
- **Attack graph:** exact inference by enumerating the possible worlds of every uncertain node and edge up to `exact_inference_max_uncertain` (14); above that, the best single path is used as a deterministic lower bound and the result is flagged. AND is an edge `group`; OR is any enabling edge.
- **Trust links** come from the BIA / dependency register feed (`BIA_SOURCE`; Mode A `sim/bia/bia.json`) and are written to Neo4j as `(:Asset)-[:TRUSTS]->(:Asset)`.
- **Prod membership:** an environment stated by the inventory (CMDB, confidence >= 0.95) outranks the classifier, which exists to fill the gaps the inventory leaves. This is a deviation from section 2 in one respect: the spec lets the classifier decide; in practice a weak model overruled the bank's own inventory and left no asset counted as Prod, so the inventory wins and the classifier's top-two rule applies only where the inventory is silent.
- **Findings without a CVE:** the section 6 table plus two kinds the spec did not list: `IAC_MISCONFIG` (treated like a missing header) and `SHADOW_API` (None / Yes / Total, CVSS proxy 8.0), both [JUDGEMENT]. `LICENSE_VIOLATION` is not scored.
- **VEX:** a human-accepted VEX statement is an append-only `vex_events` row (the `findings` table is immutable); the finding is rescored, appending a new score record. Only `not_affected` (Suppressed) and `fixed` (Resolved) close a finding. Backport reconciliation and the LLM only ever draft.
- **Leads** are rejected by the scorer (`ValueError`), not merely filtered upstream.
- **Ordering:** open findings by tier, then raw `R` descending, then KEV, then EPSS; closed and unscored last.
- **Partial runs:** a diff leaves out the entity types whose producing step failed, so a failed scan never reports every finding as REMOVED.

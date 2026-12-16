# Composite Risk Score (`0–100`): Specification v0.2

> **Status:** Proposed. **Needs sign-off from the bank's risk committee before Phase 5 is built.**
> **Implements:** PRD T5.1 · **Research and citations:** [`Risk Scoring Research.md`](Risk%20Scoring%20Research.md) · **Decision record:** [`adr/0001-composite-risk-score.md`](adr/0001-composite-risk-score.md)
> **Replaces v0.1,** whose weights (0.35/0.65), likelihood bands (0.3/0.5/0.8), 0.85-per-hop factor and 90/85/80 floors were judgement calls with no published basis.

Each constant is tagged with where it comes from:
- **[STANDARD]**: a published standard or paper
- **[MEASURED]**: computed from data praman collects
- **[BANK]**: supplied by the bank's business impact analysis (BIA)
- **[JUDGEMENT]**: our own choice, calibrated as described in §9

---

## 1. Purpose

CVSS measures severity, not risk. FIRST's own guide says Base scores "should not be used alone to assess risk". In the EPSS v3 study, remediating every CVE with CVSS ≥ 7 means fixing 58.1% of all CVEs to reach 82% coverage of exploited ones; EPSS ≥ 0.088 gets the same coverage at 7.3%.

This score ranks findings by **how urgently they need action and how likely they are to cause harm to this bank**. It uses only published methods: NIST CSWP 41 for exploitation probability, attack-graph Bayesian networks for reachability, and the SSVC Deployer tree for the action category.

## 2. Design principles

1. **Urgency comes from a standard decision tree, not from weights.** The SSVC Deployer tree sets the action category [STANDARD].
2. **Probabilities are real probabilities.** Only calibrated inputs (EPSS, KEV, LEV) and measured evidence confidence are multiplied. CVSS is never treated as a probability.
3. **Exposure and blast radius are structure, not multipliers.** They come from the attack graph, i.e. what an attacker can reach and from where.
4. **Missing data is treated as the worst case**, as SSVC and CVSS v4.0 do, and is flagged.
5. **Only a human removes a finding.** The LLM judge can add evidence but cannot suppress. Only a human-confirmed VEX `not_affected` or `fixed` statement sets a score to 0.
6. **Every score can be reproduced.** Inputs, sources, graph path and rules version are stored with the score (§8).

## 3. Inputs

| Symbol | Meaning | Source | Tag |
|---|---|---|---|
| `p(v)` | Probability that vulnerability v is or will be exploited | `max(EPSS(v), KEV(v), LEV(v))`. KEV = 1.0 if listed (CISA or ENISA), else 0. LEV as defined in NIST CSWP 41 (30-day windows) | STANDARD |
| `Exploitation(v)` | None / Public PoC / Active | Active = on KEV or exploitation reported by vendor or threat intel. PoC = public exploit code (Exploit-DB, Metasploit, GitHub). Otherwise None | STANDARD (SSVC) + MEASURED |
| `Exposure(a)` | Small / Controlled / Open | Discovery evidence. Internet-reachable = Open; partner, VPN or filtered = Controlled; local or highly controlled = Small | STANDARD (SSVC) + MEASURED |
| `Automatable(v)` | No / Yes | CVSS v4.0 supplemental `AU` if the CNA provides it; otherwise the SSVC kill-chain test (can recon, weaponisation, delivery and exploitation all be automated?) | STANDARD |
| `Safety(t)`, `Mission(t)` | SSVC Safety Impact; Mission Impact (Degraded / MEF Support Crippled / MEF Failure / Mission Failure). MEF = mission-essential function | Bank BIA per asset, approved and versioned | BANK |
| `c(edge)` | Confidence that a trust link exists | Praman's evidence ledger (`0.00–1.00`) | MEASURED |
| `τ` | Minimum path probability for a target to count as reachable | Rules file, default **0.10** until calibrated | JUDGEMENT |

## 4. Formula

### 4.1 Attack graph (blast radius and exposure)

The model follows Frigault, Wang, Singhal & Jajodia (2008):
- **Nodes:** exploits (a vulnerability on an asset) and conditions (attacker access, privileges, credentials, sessions).
- **Exploit node:** `P(e = T | all preconditions T) = p(v)`. The 2008 paper used CVSS/10 here and called it "a simple approach". We substitute the calibrated `p(v)`.
- **AND (conjunctive):** an exploit fires only if **all** of its preconditions hold.
- **OR (disjunctive):** a condition holds if **any** enabling exploit or edge holds.
- **Trust links** (shared credentials, SSO/IdP, cookies scoped to a parent domain, wildcard certificates or shared keys, shared databases, shared CI/CD or signing keys, network reachability into a more critical zone): deterministic condition edges, as in the paper. If the evidence is uncertain, `P = c(edge)`.
- **Entry point:** for an asset with Exposure = Open, the condition "attacker has network access" is TRUE (P = 1). Controlled and Small assets are reachable only through other nodes, or through an entry condition with `P = c` when the evidence supports partial access.
- **Inference:** exact Bayesian-network inference over the graph. For independent paths this reduces to `AND = ∏ pᵢ` and `OR = 1 − ∏(1 − pᵢ)`.
- **Limits:** paths of at most 6 hops **[JUDGEMENT]**; cycles removed (as in Wang et al.'s acyclic case).

**Output:** `P_path(f, t)`, the probability that finding f leads to compromise of target asset t. The asset the finding sits on is always included, with `P_path(f, a) = p(v)` when a is Open.

### 4.2 Category, score and display

```
T(f)        = { a } ∪ { t : P_path(f, t) ≥ τ }
HI(f)       = max_{t ∈ T(f)} HumanImpact(Safety(t), Mission(t))             SSVC table, §4.3
t*          = the target giving HI(f); ties broken by highest P_path
P*(f)       = P_path(f, t*)
Category(f) = SSVC_Deployer(Exploitation(v), Exposure(a), Automatable(v), HI(f))   SSVC table, §4.3

Score(f)    = Lo[c] + (Hi[c] − Lo[c]) × P*(f),   c = Category(f)
              Immediate [90,100] · Out-of-Cycle [70,89] · Scheduled [40,69] · Defer [1,39]
Shown(f)    = min( Hi[c], RoundupInt(Score(f)) )
Shown(f)    = 0  only for human-confirmed VEX not_affected (Suppressed) or fixed (Resolved)
```

- The four bands are the `Design.md` severity bands: Critical, High, Medium, Low. The mapping SSVC outcome → band is **[JUDGEMENT]**, a presentation choice.
- **The category decides urgency; `P*` only orders findings within the same category.** Because `P*` is an absolute probability, not a rank against other findings, a score changes only when that finding's own evidence changes.

### 4.3 SSVC tables (CERT/CC SSVC, Deployer v1.0.0; Human Impact v2.0.2)

**Human Impact.** Rows: Safety Impact. Columns: Mission Impact Degraded / MEF Support Crippled / MEF Failure / Mission Failure.

| Safety | Degraded | MSC | MEF | MF |
|---|---|---|---|---|
| Negligible | L | L | M | VH |
| Marginal | L | L | M | VH |
| Critical | M | H | H | VH |
| Catastrophic | VH | VH | VH | VH |

**Deployer outcomes.** Each cell gives the outcome for Human Impact L / M / H / VH (D = Defer, S = Scheduled, O = Out-of-Cycle, I = Immediate).

| Exploitation | Exposure | Automatable = No | Automatable = Yes |
|---|---|---|---|
| None | Small | D / D / S / S | D / S / S / S |
| None | Controlled | D / S / S / S | S / S / S / S |
| None | Open | D / S / S / S | S / S / S / O |
| Public PoC | Small | D / S / S / S | S / S / S / S |
| Public PoC | Controlled | D / S / S / S | S / S / S / O |
| Public PoC | Open | S / S / S / O | S / S / O / O |
| Active | Small | S / S / O / O | S / O / O / O |
| Active | Controlled | S / S / O / O | O / O / O / O |
| Active | Open | S / O / O / I | O / O / I / I |

Both tables are versioned in the rules file. If the bank customises them (for example, adding a financial-harm dimension to Human Impact), that change is a recorded **[BANK]** decision.

### 4.4 Missing or uncertain data

| Missing | Treated as | Basis |
|---|---|---|
| Exposure | Open | STANDARD: SSVC System Exposure says "if exposure is unknown, assume open" |
| Exploitation evidence (no KEV, EPSS, LEV or PoC data at all) | Exploitation = Active, `p = 1.0` | STANDARD by analogy: CVSS v4.0 treats Exploit Maturity "Not Defined" as Attacked |
| EPSS not yet published (new CVE) | `p = max(KEV, LEV)` if available, otherwise as above | STANDARD + JUDGEMENT |
| Automatable | Yes | JUDGEMENT (worst case) |
| Mission or Safety impact (asset not in BIA) | Mission Failure / Negligible, flagged `bia_missing` | JUDGEMENT (worst case); the asset is routed to the BIA owner |
| Environment classifier unsure (< 0.60) | The more critical of its top two guesses | JUDGEMENT |

## 5. Applicability (VEX and LLM judge)

| Verdict | Effect |
|---|---|
| Affected, or no verdict | Scored normally |
| LLM judge: "not applicable", no human confirmation | **No change to the score.** Flagged `needs_human_review`, with the LLM's reasoning attached as evidence |
| Human-confirmed VEX `not_affected` with justification | Shown 0, **Suppressed**. Kept and audited |
| Human-confirmed VEX `fixed` | Shown 0, **Resolved**. Kept and audited |

In v0.1 the LLM could cut a score by 30%. That number had no published basis, so it's removed. The LLM informs a human; it doesn't change the score itself.

## 6. Worked examples

Assumptions: Safety = Negligible for all assets. The BIA sets Mission Impact of prod payments and netbanking to **MEF Failure** (so HI = M), the core banking ledger to **Mission Failure** (HI = VH), and dev/UAT to **Degraded** (HI = L).

| # | Case | SSVC inputs | Category | P* | Shown |
|---|---|---|---|---|---|
| A | Log4Shell (KEV) on prod netbanking, internet, unauthenticated RCE | Active, Open, Yes, M | Out-of-Cycle | 1.0 | **89** |
| B | Same, on core banking ledger (internet) | Active, Open, Yes, VH | Immediate | 1.0 | **100** |
| C | Same CVE on internal dev, no trust paths | Active, Small, Yes, L | Scheduled | 1.0 | **69** |
| D | KEV CVE (not automatable) on internet-facing `dev-payments` that **shares DB credentials with prod payments** | Active, Open, No, HI from prod payments = M | Out-of-Cycle | 1.0 × 1.0 = 1.0 | **89** |
| E | As D, but credential-sharing evidence has confidence 0.6 | same | Out-of-Cycle | 0.6 → 81.4 | **82** |
| F | CVSS 9.8, EPSS 0.002, no public exploit, prod netbanking, internet | None, Open, Yes, M | Scheduled | 0.002 → 40.06 | **41** |
| G | As A, LLM says "not applicable", unconfirmed | as A | Out-of-Cycle | 1.0 | **89**, *needs human review* |
| H | As A, human-confirmed VEX `not_affected` | — | — | — | **0 Suppressed** |

**Example D** is the "low-criticality environment, domain-wide impact" case. Through the attack graph, the dev finding inherits prod payments' impact with no hand-set factor. Without the credential link it would be scored on dev's own impact (L): Active, Open, No, L → **Scheduled**, shown 69.

**Example F** shows what the research supports: an unexploited CVSS 9.8 is scheduled work, not an emergency. The committee may still choose a stricter policy, for example treating Public PoC as Active for internet-facing prod. That would be recorded as a **[BANK]** customisation of the tree.

## 7. Rounding

| Stage | Rule | Basis |
|---|---|---|
| Inputs | Never rounded. EPSS keeps its published precision; CVSS keeps 1 decimal. | — |
| Intermediate steps (`p`, `P_path`, `Score`) | Never rounded. Computed with `decimal.Decimal` from source strings. | CVSS v3.1 Appendix A: floating-point error makes implementations disagree |
| Display | `RoundupInt(x)`: the smallest integer ≥ x, computed in integer arithmetic (`round(x × 100000)`, then ceiling at 100000), then clamped to the category's upper bound | STANDARD: the CVSS v3.1 `Roundup` method, at integer precision. Rounding up is the cautious direction |
| Band | Fixed by the category, never by rounding; the clamp stops rounding from crossing a band | — |
| Storage | Raw `Score`, `P*` and all inputs stored unrounded | Audit |
| Sorting | Category, then raw `Score`, then KEV, then EPSS | — |
| Trend "change" | Reported when the category changes, or when the raw `Score` moves by ≥ 1.0 | JUDGEMENT |
| Confidence values | Shown with 2 decimals (`0.00–1.00`) | CLAUDE.md |

## 8. Audit and storage requirements (Phase 5 schema change)

Each scored finding stores:
- **Exploitation inputs:** `epss`, `epss_date`, `in_kev`, `kev_source`, `lev`, `p`, `exploitation`, `exploitation_source`
- **Context:** `exposure`, `exposure_evidence`, `automatable`, `automatable_source`
- **Impact and path:** `target_asset` (human-readable name), `safety_impact`, `mission_impact`, `human_impact`, `p_star`, `attack_path` (human-readable names and evidence, **never internal IDs**)
- **Result:** `category`, `raw_score`, `shown_score`, `applicability`, `applicability_source`
- **Provenance:** `flags[]`, `rules_version`, `bia_version`

The rules file holds the SSVC tables, τ, the band mapping and the hop limit. It is loaded and hashed the same way as `target_policy.yml`, and its hash is stored on every score. When EPSS, KEV or the BIA change, current findings are rescored; past snapshots keep their original inputs and versions.

## 9. Calibration (before sign-off)

1. **Backtest** using the EPSS evaluation measures:
   - coverage = TP / (TP + FN)
   - efficiency = TP / (TP + FP)
   - effort = share of findings to remediate

   Compare praman against "CVSS ≥ 7" and "EPSS alone" on historical exploitation data.
2. **Tune τ** to maximise coverage at the effort the bank can sustain.
3. **Independence check:** compare BN results with and without dependencies between repeated exploits of the same vulnerability. NIST CSWP 41 and Frigault et al. both name independence as a source of error.
4. **BIA sign-off:** the bank approves Mission and Safety impact per asset, and any customisation of the SSVC tables, with approver and version recorded.

## 10. Edge cases

| Case | Handling |
|---|---|
| No CVSS (e.g. NVD backlog) | CVSS isn't a score input. It's only used to derive Automatable and as a display field. Missing Automatable → Yes |
| NVD and CNA vectors disagree | Use whichever gives the worse Automatable; show both |
| Vague CVE description or unclear affected versions | Applicability unknown → scored as affected, flagged `needs_triage` |
| Rejected CVE | Removed from scoring, removal logged |
| Disputed CVE | Kept and flagged, no reduction |
| Invalid inputs (NaN, EPSS outside [0,1], negative confidence) | **Rejected** with an error, never clamped silently |
| Hostname says dev but traffic shows prod data | Evidence wins; BIA mapping follows the evidence |
| Server renamed to lower its score | Impact comes from the BIA and evidence, not the name; changes are audited |
| WAF or CDN in front | A verified virtual patch is recorded as evidence that removes the exploit's entry edge (`c` reduced by the verified effectiveness). An unverified WAF changes nothing |
| Distro backported the fix but the banner still shows the old version | Handled by applicability (VEX); never by changing `p` |
| Vulnerable library deep in the dependency tree, reachability unknown | Scored as affected, flagged `reachability_unknown` |
| Third-party SaaS | Scored the same; routed to vendor risk management |
| Graph incomplete (Mode A, or missing telemetry) | `P_path` is a lower bound and labelled as such |
| Cycles | Removed before inference |
| Same CVE on many assets | Scored per asset |
| Same CVE found by both SBOM and fingerprinting | Deduplicated by (asset, component purl, CVE); evidence from both kept |
| Findings without a CVE (takeover, exposed secrets, shadow API, admin login page, weak TLS, expired certificate, directory listing) | SSVC inputs taken from a per-type mapping table in the rules file (**[JUDGEMENT]**, calibrate). `p = 1.0` for directly usable exposures (dangling DNS, exposed secrets), otherwise worst case until calibrated |

### Rollups

| Level | Rule | Basis |
|---|---|---|
| Asset probability | `P_asset = 1 − ∏(1 − p_i)` over the asset's applicable findings | STANDARD (EPSS authors' aggregation) |
| Asset category and score | Highest finding category, and the highest shown score within it | JUDGEMENT |
| Domain or executive | Counts per category, plus the top-N findings. Never a mean | JUDGEMENT |

## 11. Required tests (Phase 5)

- **Ordering (`Phases.md`):** KEV + internet + prod ranks above the same CVE in dev (A > C).
- **Probability:** `p = max(EPSS, KEV, LEV)`. Check the LEV implementation against the published equation using hand-computed windows (including the partial last window).
- **Attack graph:**
  - The Frigault et al. example (A = B = 0.3, C = 0.4) gives P(C) = 0.204.
  - AND requires all preconditions; OR follows 1 − ∏(1 − p).
  - Cycles are removed; the hop limit is respected.
- **SSVC:**
  - All 72 Deployer cells and all 16 Human Impact cells match §4.3.
  - Active exploitation never yields Defer.
- **Missing data:** unknown exposure → Open; no exploitation data → Active with p = 1; asset not in BIA → Mission Failure, flagged.
- **Rounding:** 81.4 → 82; 89.2 in Out-of-Cycle → 89 (clamped); 40.058 → 41. Decimal and integer arithmetic only.
- **Applicability:** an unconfirmed LLM "not applicable" leaves the score unchanged; human-confirmed VEX → 0.
- **Invalid input:** raises errors.
- **Determinism:** same inputs, rules version and BIA version → same score.
- **Worked examples:** every row of §6 is a test case.

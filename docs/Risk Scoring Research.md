# Composite Risk Score: Research Basis and Proposed Formula (v0.2)

> **Note:** the adopted model is now [`Risk Scoring.md`](Risk%20Scoring.md) v0.3 (CISA SSVC tier + Probabilistic Expected Risk; [ADR 0003](adr/0003-ssvc-cisa-and-expected-risk.md)). The sources below (EPSS, KEV, CVSS v4.0, SSVC, NIST CSWP 41, Frigault et al.) remain the basis for its inputs and attack graph; the v0.2 formula itself is superseded.
*Generated: 2026-12-16 · Method: ECC `deep-research` · Primary sources read in full: 6 · Confidence: High for sourced parts, Medium for the overall combination (see §6)*

> This report replaces the judgement-based formula in `Risk Scoring.md` v0.1 (its weights 0.35/0.65, the likelihood bands 0.3/0.5/0.8, the 0.85-per-hop factor, and floors at 90/85/80).
> Every constant below is tagged **[STANDARD]** (taken from a published standard or paper), **[MEASURED]** (computed from data praman collects), **[BANK]** (must come from the bank's own business impact analysis) or **[JUDGEMENT]** (our choice, to be calibrated).

---

## Executive summary

No published standard defines a single 0–100 score combining CVSS, EPSS, KEV, exposure, criticality and blast radius. Each part does have a published, research-backed method, though, and they fit together without invented weights:

1. **Probability of exploitation:** NIST CSWP 41's `Composite_Probability = max(EPSS, KEV, LEV)`.
2. **Blast radius and exposure:** attack-graph Bayesian networks. Each step's probability holds only when its preconditions are met. Steps that need all of their preconditions (AND) multiply; goals reachable by any of several routes (OR) combine as 1 − Π(1 − p).
3. **Action category:** the CISA/CMU-SEI **SSVC Deployer decision tree** (Defer / Scheduled / Out-of-Cycle / Immediate). This replaces our hand-made floors.
4. **0–100 number:** the SSVC category sets the band, and the attack-path probability sets the position inside the band.
5. **Rounding:** follows CVSS v3.1 Appendix A (`Roundup`, done in integer arithmetic).

CVSS stays in the model, but only for what FIRST says it measures: **severity, not risk**.

---

## 1. Why CVSS alone is not a risk score

- FIRST's CVSS v4.0 user guide has a section titled "CVSS Base Score (CVSS-B) Measures Severity, not Risk". It says Base scores "are designed to measure the severity of a vulnerability and should not be used alone to assess risk" ([FIRST CVSS v4.0 User Guide](https://www.first.org/cvss/v4.0/user-guide)).
- Allodi & Massacci (2014) used a case-control study and found that a high CVSS score is no better than random selection at predicting exploitation in the wild ([ACM TISSEC 17(1)](https://iris.unitn.it/handle/11572/99654)).
- EPSS v3 paper (Jacobs et al. 2023), at about 82% coverage:
  - **CVSS ≥ 7** needs remediating **58.1%** of all CVEs.
  - **EPSS ≥ 0.088** needs **7.3%** for the same coverage.
  - At the best F1 thresholds, efficiency is **6.5%** for CVSS versus **78.5%** for EPSS.

  ([arXiv 2302.14172](https://arxiv.org/html/2302.14172v2))
- How the CVSS numbers are produced:
  - **v3.1** uses fixed, expert-chosen constants: ISS = 1 − (1−C)(1−I)(1−A); Exploitability = 8.22 × AV × AC × PR × UI; Scope Changed ×1.08.
  - **v4.0** has no equation at all. 15 million vectors were grouped into **270 equivalence sets**, ranked by experts through pairwise comparisons (Elo), and the score comes from a lookup table with interpolation ([FIRST CVSS v3.1 Spec](https://www.first.org/cvss/v3.1/specification-document), [v4.0 Spec](https://www.first.org/cvss/v4.0/specification-document), [v4.0 User Guide](https://www.first.org/cvss/v4.0/user-guide)).

  **CVSS itself is calibrated expert judgement**, not a derived quantity.

## 2. Probability of exploitation: NIST CSWP 41

Mell & Spring, *Likely Exploited Vulnerabilities*, NIST CSWP 41, 19 May 2025 ([PDF](https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.41.pdf)). Equations as published:

```
LEV(v, d0, dn) ≥ 1 − ∏_{di ∈ dates(d0, dn, 30)} ( 1 − epss(v, di) × weight(di, dn, 30) )
    weight(di, dn, w) = winsize(di, dn, w) / w
    winsize = w if datediff(di, dn) ≥ w, else datediff(di, dn)

Composite_Probability(v, dn) = max( EPSS(v, dn), KEV(v, dn), LEV(v, d0, dn) )
    KEV(v, dn) = 1.0 if v is on the KEV list on dn, else 0
```

- NIST explains the reason: EPSS "provides inaccurate scores for previously exploited vulnerabilities… For this reason, EPSS should not be used alone when prioritizing enterprise vulnerability remediation."
- Setting KEV entries to 1.0 and taking the max with LEV "covers then both the chance that the vulnerability was previously exploited… and the chance that it will be exploited."
- EPSS itself outputs "true probabilities (i.e., probability of any exploitation activity being observed in the next 30 days)", with a Brier score of 0.0162 ([EPSS v3 paper](https://arxiv.org/html/2302.14172v2)).
- **Stated limitations:**
  - LEV is a **lower bound**, and it may carry "small dependent errors if the equation incorrectly assumes independence" (CSWP 41 §8).
  - EPSS training data is biased toward network-based attacks and perimeter devices (EPSS v3 §VI-B).

**Used in praman as:** `p(v) = Composite_Probability(v)` **[STANDARD]**. This replaces our 0.3/0.5/0.8 bands.

## 3. Blast radius and exposure: attack-graph Bayesian networks

Frigault, Wang, Singhal & Jajodia, *Measuring Network Security Using Dynamic Bayesian Network*, ACM QoP 2008 (NIST-hosted [PDF](https://csrc.nist.gov/CSRC/media/Projects/Measuring-Security-Risk-in-Enterprise-Networks/documents/qop2008_DBN_paper.pdf)). This builds on Wang et al.'s *Attack Graph-Based Probabilistic Security Metric* (DBSec 2008, [NIST record](https://csrc.nist.gov/pubs/conference/2008/07/16/an-attack-graphbased-probabilistic-security-metric/final)), which is paywalled and was not read.

As published:
- The attack graph G(E ∪ C, Rr ∪ Ri) has exploits E and conditions C. Each exploit gets a conditional probability: **`P(e = T | all preconditions of e are T) = BS/10`** (Eq. 2). The authors call dividing CVSS by 10 "a simple approach".
- **Conjunctive (AND):** `P(e_{n+1} = T | X) = 0` whenever any required precondition is false.
- **Disjunctive (OR):** `P(e_{n+1} = T | X) = 1` (for the condition) when at least one enabling exploit is true.
- Their worked example: exploits A and B each have p = 0.3 and give two alternative routes to C (p = 0.4). Then P(C) = 0.4 × (1 − 0.7 × 0.7) = **0.204**, which we re-computed and confirmed. With independent steps, this is the familiar `AND = ∏ pᵢ`, `OR = 1 − ∏(1 − pᵢ)`.
- **Stated assumption:** "exploits of different vulnerabilities are independent unless…". The authors note this can be false, for example a repeated exploit of the same vulnerability getting easier.
- **Asset-level aggregation:** the EPSS authors also suggest computing "the probability that at least one of this asset's vulnerabilities will be exploited", which is the same OR rule ([EPSS v3](https://arxiv.org/html/2302.14172v2)).

**Used in praman as:**
- **Exploit nodes:** `P(e | preconditions) = p(v)` from §2. This swaps in a calibrated probability where the 2008 paper used CVSS/10. **[STANDARD structure + STANDARD input. The substitution is our inference:** EPSS is calibrated (Brier 0.0162), while CVSS/10 is not a probability.**]**
- **Exposure becomes structure, not a weight.** For an internet-facing asset, the attacker-access precondition is TRUE (P = 1). An internal asset is reachable only through other nodes. **[STANDARD]**
- **Trust links** (shared credentials, SSO, parent-domain cookies, shared CI/CD): modelled as deterministic condition edges, as in the paper (CPD values 0/1). When the evidence for an edge is uncertain, the edge gets praman's evidence confidence `c ∈ [0,1]`. **[MEASURED]** This replaces our 0.85-per-hop factor.
- **Blast-radius probability:** `P_path(f → t)` = the probability of reaching target asset t starting from finding f, computed by BN inference with AND/OR CPDs. **[STANDARD]**
- **Asset rollup:** `P_asset = 1 − ∏(1 − p_i)` over the asset's findings. **[STANDARD]** This replaces "+2 per finding".

## 4. Action category: SSVC Deployer tree (CISA / CMU SEI)

SSVC (Stakeholder-Specific Vulnerability Categorization) decides an action rather than a number ([CERT/CC SSVC docs: Deployer tree](https://certcc.github.io/SSVC/howto/deployer_tree/); [CISA SSVC](https://cisa.gov/ssvc); [CISA SSVC Guide](https://www.cisa.gov/sites/default/files/publications/cisa-ssvc-guide%20508c.pdf)). A bank that patches its own systems is a **deployer** in SSVC's terms.

**Inputs and how praman fills them:**

| Decision point | Values | Praman source | Tag |
|---|---|---|---|
| Exploitation | None / Public PoC / Active | Active if on KEV or vendor/threat intel reports exploitation; PoC if public exploit code exists (Exploit-DB / Metasploit / GitHub); otherwise None | STANDARD + MEASURED |
| System Exposure | Small / Controlled / Open | From discovery: internet-reachable = Open, partner/VPN/filtered = Controlled, local/highly controlled = Small. **The SSVC docs say: if exposure is unknown, assume Open.** | STANDARD + MEASURED |
| Automatable | No / Yes | CVSS v4 supplemental metric `AU` if the CNA provides it, otherwise the SSVC kill-chain test (can steps 1–4 be automated?) | STANDARD |
| Human Impact | Low / Medium / High / Very High | SSVC table of Safety Impact × Mission Impact, using the **most critical target reachable** in §3 | STANDARD table, **BANK** inputs |

**Human Impact table** (rows: Safety Impact; columns: Mission Impact Degraded / MEF Support Crippled / MEF Failure / Mission Failure; MEF = mission-essential function):
- Negligible or Marginal: L / L / M / VH
- Critical: M / H / H / VH
- Catastrophic: VH / VH / VH / VH

**Deployer outcome table.** Each cell gives the outcome for Human Impact = L / M / H / VH (D = Defer, S = Scheduled, O = Out-of-Cycle, I = Immediate):

| Exploitation | Exposure | Auto = N | Auto = Y |
|---|---|---|---|
| None | Small | D/D/S/S | D/S/S/S |
| None | Controlled | D/S/S/S | S/S/S/S |
| None | Open | D/S/S/S | S/S/S/O |
| PoC | Small | D/S/S/S | S/S/S/S |
| PoC | Controlled | D/S/S/S | S/S/S/O |
| PoC | Open | S/S/S/O | S/S/O/O |
| Active | Small | S/S/O/O | S/O/O/O |
| Active | Controlled | S/S/O/O | O/O/O/O |
| Active | Open | S/O/O/I | O/O/I/I |

The docs state: "An active state of Exploitation will never result in a defer priority."

This **replaces the floors F1–F3**. The override logic now comes from CISA's published tree, not from us.

## 5. The formula (v0.2)

```
For finding f (vulnerability v on asset a):

  p(v)        = max(EPSS(v), KEV(v), LEV(v))                          [STANDARD: NIST CSWP 41]
  P_path(f,t) = BN inference over the attack graph from f to target t
                (exploit nodes = p(v'), trust edges = evidence confidence,
                 AND = all preconditions, OR = any)                    [STANDARD: Frigault/Wang 2008; MEASURED edges]
  T(f)        = { targets t : P_path(f,t) ≥ τ }  ∪ { a }               [τ: JUDGEMENT, calibrate]
  HI(f)       = max over t ∈ T(f) of HumanImpact(Safety(t), Mission(t)) [STANDARD table; BANK inputs]
  Category(f) = SSVC_Deployer(Exploitation(v), Exposure(a), Automatable(v), HI(f))   [STANDARD]
  P*(f)       = P_path(f, t*), where t* is the target that set HI(f)

  Score(f)    = Lo[Category] + (Hi[Category] − Lo[Category]) × P*(f)
                Immediate → [90,100] · Out-of-Cycle → [70,89] · Scheduled → [40,69] · Defer → [1,39]
                                                                       [JUDGEMENT: bands from Design.md]
  Shown       = min( Hi[Category], Roundup_int(Score) )                [STANDARD: CVSS v3.1 App. A, adapted to integers]
  0           = reserved for human-confirmed VEX not_affected / fixed (Suppressed / Resolved)
```

**Why it has this shape:**
- **The band carries the decision; the position carries the probability.** Everything that decides urgency comes from SSVC. P\* only orders findings within the same decision, so it can never push a finding into a different action.
- **P\* is an absolute probability, not a rank against other findings.** A finding's score changes only when its own evidence changes, which matters for RBI audit reproducibility.
- **The clamp to `Hi[Category]`** stops rounding up from crossing into the next band.

**Constants that are still judgement:** the four band boundaries (a presentation choice, taken from `Design.md`) and τ, the path-probability threshold for counting a target as reachable. Everything else comes from a standard, is measured, or is supplied by the bank.

### Missing data: worst case, as the standards do it
- **Exposure unknown → Open.** [STANDARD: SSVC System Exposure default]
- **Exploit Maturity unknown → treated as Attacked.** [STANDARD: CVSS v4.0, where Not Defined (X) is treated as the worst case, Attacked] For praman, an exploitation status with no data at all becomes p = 1, flagged. Using the CVSS v4 default this way is our inference.
- **Automatable unknown → Yes**, and **Technical Impact unknown → Total**. [JUDGEMENT, by the same worst-case principle]
- **EPSS not yet published for a new CVE:** p = max(KEV, LEV) where available, otherwise the worst case above. [STANDARD + JUDGEMENT]

### Rounding: CVSS v3.1 Appendix A
- FIRST defines `Roundup` as "the smallest number, specified to 1 decimal place, that is equal to or higher than its input". It is implemented with integer arithmetic (`round(input × 100000)`), because floating-point error such as 0.1 + 0.2 = 0.30000000000000004 made different implementations disagree ([FIRST v3.1 Spec §7 and Appendix A](https://www.first.org/cvss/v3.1/specification-document)).
- Praman uses the same idea at **integer** precision: round up, using integer arithmetic. Rounding up is the cautious direction, consistent with CVSS.
- **Not rounded:** stored inputs, intermediate values, `P_path`, raw `Score`.

## 6. Worked examples (v0.2)

Assume Safety = Negligible for all banking assets. The bank's BIA sets Mission Impact for prod payments and netbanking to MEF Failure, which gives Human Impact M.

| Case | SSVC inputs | Category | P* | Score |
|---|---|---|---|---|
| Log4Shell, prod netbanking, internet | Active, Open, Y, M | Out-of-Cycle | 1.0 (KEV) | **89** |
| Same, but the BIA says Mission Failure (HI VH) | Active, Open, Y, VH | Immediate | 1.0 | **100** |
| Same CVE on internal dev, no trust path | Active, Small, Y, L | Scheduled | 1.0 | **69** |
| KEV CVE (not automatable) on internet-facing `dev-payments` with shared DB credentials to prod payments | Active, Open, N, HI from prod target = M (without the link: L → Scheduled, 69) | Out-of-Cycle | 1.0 × 1.0 (credential edge) = 1.0 | **89** |
| Same, but the credential-sharing evidence has confidence 0.6 | same | Out-of-Cycle | 0.6 | **82** (70 + 19 × 0.6 = 81.4, rounded up) |
| CVSS 9.8, EPSS 0.002, no PoC, prod internet | None, Open, Y, M | Scheduled | 0.002 | **41** |

The fourth row is the "low-criticality environment, domain-wide impact" case. It is now caught **structurally**: the dev finding inherits the prod target's Human Impact through the attack graph, with no hand-set factor.

## 7. How to justify the model to the risk committee

1. **Backtest with the EPSS evaluation measures:**
   - Coverage = TP / (TP + FN).
   - Efficiency = TP / (TP + FP).
   - Effort = % of findings to remediate.

   Compare praman's ordering with "CVSS ≥ 7" and "EPSS alone" on historical data ([EPSS v3 §V](https://arxiv.org/html/2302.14172v2)).
2. **Calibrate τ** to maximise coverage at the effort the bank can afford. The EPSS paper notes smaller teams "may prefer to emphasize efficiency over coverage".
3. **Check the independence assumption:** compare BN inference with and without dependency on shared vulnerabilities, which both CSWP 41 and Frigault et al. flag as a source of error.
4. **Record the bank's inputs:** Mission Impact and Safety per asset (the BIA), with the approver and the rules version.

## 8. Gaps and caveats

- **Wang et al. 2008** (DBSec) is paywalled and was not read. Its AND/OR rules are taken from the same group's NIST-hosted QoP 2008 paper, which restates them.
- **The CISA SSVC guide** (coordinator tree: Track / Track* / Attend / Act) lays its decision tree out as a diagram, and the full mapping wasn't extracted. This report uses the **Deployer** tree, which was read in full from the CERT/CC docs and fits a bank better.
- **CERT/CC also documents a "CISA BOD 26-04 Response Model"** (KEV × Publicly Exposed × Automatable × Technical Impact → FSU/60D/14D/3D/3DF). Only one source mentions it, so it isn't used here. Worth reviewing if it applies to the bank.
- **SSVC's Human Impact table weights safety heavily.** A bank may want a financial-harm dimension instead. SSVC is designed to be customised per stakeholder, but any change becomes a **[BANK/JUDGEMENT]** decision and must be recorded.
- **FAIR** (Open Group O-RT/O-RA: risk = loss event frequency × loss magnitude, estimated by Monte Carlo) and **NIST SP 800-30** (likelihood × impact, semi-quantitative 0–100 bands) back the likelihood × impact *structure*. They were checked from secondary sources only and aren't needed for the formula above.
- **EPSS findings are from the v3 paper (2023).** Later EPSS model versions weren't checked.

## Sources

1. [FIRST CVSS v3.1 Specification](https://www.first.org/cvss/v3.1/specification-document): base equations, Roundup definition, Appendix A floating-point handling.
2. [FIRST CVSS v4.0 Specification](https://www.first.org/cvss/v4.0/specification-document): MacroVectors, Exploit Maturity (X treated as Attacked), Automatable.
3. [FIRST CVSS v4.0 User Guide](https://www.first.org/cvss/v4.0/user-guide): "Measures Severity, not Risk"; how the 270 equivalence sets were built.
4. [Mell & Spring, NIST CSWP 41 (2025)](https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.41.pdf): LEV, LEV2, Composite_Probability.
5. [Jacobs et al., EPSS v3, arXiv 2302.14172](https://arxiv.org/html/2302.14172v2): probabilities, coverage/efficiency, CVSS vs EPSS numbers.
6. [Frigault, Wang, Singhal, Jajodia, QoP 2008](https://csrc.nist.gov/CSRC/media/Projects/Measuring-Security-Risk-in-Enterprise-Networks/documents/qop2008_DBN_paper.pdf): attack graph as Bayesian network, AND/OR conditional probabilities, independence assumption.
7. [Wang et al., DBSec 2008 (NIST record)](https://csrc.nist.gov/pubs/conference/2008/07/16/an-attack-graphbased-probabilistic-security-metric/final): attack graph-based probabilistic metric (not read; paywalled).
8. [CERT/CC SSVC: Deployer tree](https://certcc.github.io/SSVC/howto/deployer_tree/), [Outcomes](https://certcc.github.io/SSVC/reference/decision_points/outcomes/), [System Exposure](https://certcc.github.io/SSVC/reference/decision_points/system_exposure/), [Human Impact](https://certcc.github.io/SSVC/reference/decision_points/human_impact/), [CISA response models](https://certcc.github.io/SSVC/howto/cisa_response/).
9. [CISA SSVC Guide](https://www.cisa.gov/sites/default/files/publications/cisa-ssvc-guide%20508c.pdf): decision point definitions (Exploitation, Technical Impact, Automatable, Mission Prevalence, Public Well-Being).
10. [Allodi & Massacci, ACM TISSEC 2014](https://iris.unitn.it/handle/11572/99654): CVSS as an exploitation predictor (abstract only).
11. [Poolsappasit, Dewri, Ray, IEEE TDSC 2012](https://cs.du.edu/~rdewri/data/MyPapers/Journals/2011TDSC.pdf): Bayesian attack graphs for dynamic risk management (not read in full).
12. [NIST SP 800-30 Rev. 1](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-30r1.pdf) and [Open FAIR](https://pubs.opengroup.org/security/openfair-process-guide): likelihood × impact structure (secondary only).

## Methodology
- 14 web searches.
- 7 primary-document fetches. Two NIST PDFs and one CISA PDF were extracted locally with `pdftotext`, because the fetcher returned raw PDF bytes.
- Every equation quoted in §2 and §3 was checked against the extracted text. The worked-example numbers in §3 and §6 were recomputed.
- Sub-questions:
  1. How is CVSS computed, and is it a risk measure?
  2. What is the best published exploitation probability?
  3. How do probabilities combine across attack paths?
  4. What standard decides the action category?
  5. How should the result be rounded?

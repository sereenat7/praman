# ADR 0001: Composite risk score model

- **Status:** Superseded by [ADR 0003](0003-ssvc-cisa-and-expected-risk.md) (CISA SSVC tier + Probabilistic Expected Risk). Kept for history; the attack-graph, worst-case, rounding and human-only-suppression decisions carry forward into ADR 0003.
- **Applies to:** PRD T5.1, Phase 5 (Multi-Factor Risk Scorer)
- **Specification:** [`../Risk Scoring.md`](../Risk%20Scoring.md) · **Research and citations:** [`../Risk Scoring Research.md`](../Risk%20Scoring%20Research.md)

## Context

PRD T5.1 asks for a `0–100` score combining CVSS, EPSS, KEV, internet exposure, environment criticality and Neo4j blast radius. `Phases.md` requires KEV + internet-facing + prod to outrank dev.

The first draft (v0.1) used weights, likelihood bands, a per-hop decay factor and floors that had no published basis. Analysts, auditors and RBI examiners need every number to be explainable and reproducible.

## Decision

Build the score only from published methods. Where a judgement call is unavoidable, label it as one.

1. **Exploitation probability:** `p(v) = max(EPSS, KEV, LEV)`, the Composite_Probability equation in NIST CSWP 41 (2025).
2. **Blast radius and exposure:** an attack graph treated as a Bayesian network (Frigault, Wang, Singhal & Jajodia 2008).
   - Exploit nodes carry `p(v)`; the paper's CVSS/10 is replaced with a calibrated probability.
   - AND means all preconditions; OR means any.
   - Trust links are deterministic edges, weighted by measured evidence confidence where the evidence is uncertain.
   - Internet exposure is the attacker's entry condition, not a multiplier.
3. **Urgency:** the CISA/CMU SEI **SSVC Deployer tree**. Inputs: Exploitation, System Exposure, Automatable, Human Impact. Human Impact is taken from the most critical asset reachable at path probability ≥ τ. The outcome is Defer, Scheduled, Out-of-Cycle or Immediate.
4. **0–100 number:**
   - The category picks the band: Immediate 90–100, Out-of-Cycle 70–89, Scheduled 40–69, Defer 1–39, matching the `Design.md` bands.
   - The path probability `P*` sets the position within the band.
5. **Missing data → worst case.** This follows SSVC's "unknown exposure → open" and CVSS v4.0's "Exploit Maturity not defined → Attacked".
6. **Rounding:** the CVSS v3.1 Appendix A `Roundup` method (integer arithmetic, rounding up), at integer precision, clamped to the category's band.
7. **Only humans suppress.** A human-confirmed VEX `not_affected` or `fixed` statement sets the score to 0. The LLM judge's verdict is evidence only.
8. **Rules live in a versioned file** (SSVC tables, τ, bands, hop limit). Its hash is stored on every score, along with the BIA version.

## Alternatives considered

| Option | Why not chosen |
|---|---|
| CVSS base score alone | FIRST says it "measures severity, not risk". Allodi & Massacci (2014): no better than random at predicting exploitation. EPSS v3 study: CVSS ≥ 7 needs 58.1% effort for 82% coverage, EPSS 7.3% |
| v0.1 weighted formula with floors | Its weights and floors had no published basis and could not be defended to auditors |
| EPSS alone | NIST CSWP 41: EPSS is inaccurate for previously exploited vulnerabilities and "should not be used alone"; it also ignores asset context |
| SSVC alone | Gives four categories but no ordering inside each one; the bank needs a ranked queue |
| FAIR (loss frequency × magnitude, Monte Carlo) | Needs monetary loss estimates for every asset, which the bank can't yet supply. Revisit once the BIA includes loss figures |
| Vendor scores (Qualys TruRisk, Tenable VPR) | Proprietary weights or models; can't be reproduced for audit |

## Consequences

- **Benefits:**
  - Every constant is either standard-derived, measured, bank-supplied, or explicitly marked as judgement.
  - The low-criticality asset with domain-wide reach is caught by the graph's structure.
  - Scores change only when the finding's own evidence changes.
- **Remaining judgement calls:**
  - τ (default 0.10)
  - the hop limit (6)
  - the SSVC outcome → band mapping
  - SSVC inputs for findings without a CVE

  All are calibrated by a coverage/efficiency backtest.
- **Costs:**
  - The Phase 5 schema stores the scoring inputs, attack path, and rules and BIA versions.
  - The bank must supply Mission and Safety impact per asset (BIA).
  - Bayesian-network inference must be implemented over the Neo4j graph.
- **Assumption:** exploits are treated as independent, as in CSWP 41 and Frigault et al.; both name this as a source of error. Phase 5 tests measure its effect.
- **Open questions for the committee:**
  1. Should Human Impact get a financial-harm dimension (an SSVC customisation)?
  2. Should Public PoC count as Active for internet-facing prod (stricter than standard SSVC)?

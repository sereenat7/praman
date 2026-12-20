# ADR 0003: CISA SSVC tier with Probabilistic Expected Risk

- **Status:** Accepted for implementation. Supersedes [ADR 0001](0001-composite-risk-score.md).
- **Applies to:** PRD T5.1, Workstream A (standards-based risk scoring)
- **Specification:** [`../Risk Scoring.md`](../Risk%20Scoring.md) v0.3

## Context

The AU Bank roadmap requires the CMU SEI / CISA SSVC decision tree (Act, Attend, Track\*, Track) paired with a probabilistic Expected Risk number:
`100 × P_threat × P_reach × (CVSS-BE / 10) × B_blast`, stored exactly in PostgreSQL and shown as a rounded integer plus the raw value.

ADR 0001 (v0.2, never implemented) chose the SSVC *Deployer* tree and a category-band score in which the LLM could not change the number and CVSS was not a factor. No scoring code or schema existed when this decision was made, so nothing built is broken by the change.

## Decision

1. **Tier:** the CISA SSVC tree (CERT/CC `cisa_coordinator_2_0_3`, 36 rows) with decision points Exploitation, Automatable, Technical Impact and Mission & Well-Being. The tier is the primary sort key.
2. **Number:** Expected Risk exactly as the roadmap defines it. `P_threat` = 1.0 for KEV, else EPSS. `P_reach` = exposure × AI applicability, 0 for VEX `not_affected`. `CVSS-BE` = CVSS v4.0 Base + Environmental, with BIA security requirements. `B_blast` = reachable-Prod ratio from the Neo4j attack graph.
3. **Kept from ADR 0001:**
   - the Bayesian attack graph, which now supplies exposure and blast radius;
   - worst case for missing data;
   - Decimal arithmetic and integer Roundup for display;
   - versioned, hashed rules file;
   - append-only, reproducible score records with human-readable paths;
   - only humans suppress (VEX acceptance).
4. **Guardrails on the AI factor:** the LLM applicability probability affects only the number, never the tier. Every discount is flagged `ai_discounted`, and `R_without_ai` is stored and shown.
5. **Leads never score:** threat and leak leads (`LEAD_UNCORROBORATED`) cannot raise Exploitation or create a scored finding until a human corroborates them.

## Consequences

- An Act-tier KEV finding stays at the top of the queue even if the LLM discounts its Expected Risk.
- `B_blast` is a ratio of the Prod estate, so Expected Risk values are small in large estates and 0 when no Prod reach is measured. The UI shows the reason next to every 0.
- The bank must still supply BIA Mission Prevalence, Public Well-Being Impact and CR/IR/AR per asset, plus vendor criticality.
- The remaining judgement calls (τ, hop limit, Prod-membership rule, non-CVE mapping) are tuned with the evaluation harness, and every change gets a new rules version.

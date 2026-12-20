"""Private-VPC LLM CVE Applicability Judge (PRD T3.3, Risk Scoring.md §5).

The judge reads one deduplicated CVE finding plus its context (exposure, WAF/CDN,
environment, API authentication, Trivy/Dependency-Track status, VEX state) and
returns a verdict, an ``applicability_probability`` and a written justification.

Guardrails (G4):

* The verdict is **evidence only**. It feeds ``A(f)`` in Expected Risk and never
  the SSVC tier; it never suppresses a finding.
* ``unknown`` verdicts, an unreachable LLM, or invalid output mean *no verdict*
  (``A = 1.0``). Nothing defaults towards "not applicable".
* Verdict and probability must agree (affected => p >= 0.5, not_affected => p <= 0.5).
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from decimal import ROUND_HALF_EVEN, Decimal
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from ml.llm_client import LlmOutputError, LlmUnavailableError, PrivateLlmClient
from vuln.models import Finding, FindingKind

JUDGE_PROMPT_VERSION = "cve-judge-2026-12-18.1"

SYSTEM_PROMPT = """You are a vulnerability applicability analyst for a bank's security team.
You decide whether a CVE reported on a software component is actually applicable and
exploitable in the described deployment. Use only the facts given. Consider: whether the
vulnerable function or configuration is plausibly in use, network exposure, authentication in
front of the component, WAF/CDN presence (an unverified WAF is not a mitigation), environment,
and distribution backports. If the facts are insufficient, answer "unknown".
Return JSON only."""


class CveVerdict(BaseModel):
    model_config = ConfigDict(extra="forbid")

    verdict: Literal["affected", "not_affected", "unknown"]
    applicability_probability: float = Field(ge=0.0, le=1.0)
    justification: str = Field(min_length=10, max_length=2000)
    considered_facts: list[str] = Field(default_factory=list, max_length=12)

    @model_validator(mode="after")
    def _consistent(self) -> CveVerdict:
        p = self.applicability_probability
        if self.verdict == "affected" and p < 0.5:
            raise ValueError("verdict 'affected' needs applicability_probability >= 0.5")
        if self.verdict == "not_affected" and p > 0.5:
            raise ValueError("verdict 'not_affected' needs applicability_probability <= 0.5")
        return self


@dataclass(frozen=True)
class JudgeContext:
    finding: Finding
    environment: str | None
    internet_facing: bool | None
    edge: dict[str, Any]
    """CDN / WAF / cloud provider names for the asset (unverified unless stated)."""
    api_auth: list[str]
    """Authentication types of APIs exposed by the asset."""


@dataclass(frozen=True)
class JudgeOutcome:
    finding_key: str
    verdict: str | None
    applicability_probability: Decimal | None
    """``None`` = no verdict => ``A(f) = 1.0`` downstream."""
    justification: str | None
    model: str | None
    status: Literal["judged", "unknown", "llm_unavailable", "invalid_output", "skipped"]
    prompt_version: str = JUDGE_PROMPT_VERSION


def render_facts(ctx: JudgeContext) -> str:
    f = ctx.finding
    cvss = [f"CVSS {c.version} {c.vector or ''} base={c.base_score}" for c in f.cvss]
    facts = {
        "cve": f.identifier,
        "aliases": list(f.aliases),
        "title": f.title,
        "description": str(f.details.get("description", ""))[:1500],
        "cwes": f.details.get("cwes", []),
        "component": f.component.label if f.component else None,
        "asset": f.asset_fqdn,
        "environment": ctx.environment,
        "internet_facing": ctx.internet_facing,
        "edge": ctx.edge,
        "api_authentication": ctx.api_auth,
        "cvss": cvss,
        "epss": str(f.epss) if f.epss is not None else None,
        "known_exploited": bool(f.kev and f.kev.in_kev),
        "sources": [s.value for s in f.sources],
        "flags": list(f.flags),
        "trivy_status": f.details.get("trivy_status"),
        "dependency_track_analysis": f.details.get("dtrack_analysis_state"),
        "fixed_versions": list(f.fixed_versions),
    }
    return "Finding facts (JSON):\n" + json.dumps(facts, indent=1, sort_keys=True, default=str)


def _probability(value: float) -> Decimal:
    # The JSON number is parsed as a float; fix it to 4 decimals exactly for storage.
    return Decimal(repr(value)).quantize(Decimal("0.0001"), rounding=ROUND_HALF_EVEN)


async def judge(client: PrivateLlmClient, ctx: JudgeContext) -> JudgeOutcome:
    key = ctx.finding.dedup_key
    if ctx.finding.kind is not FindingKind.CVE:
        return JudgeOutcome(key, None, None, None, None, "skipped")
    try:
        result = await client.structured(
            system=SYSTEM_PROMPT, user=render_facts(ctx), schema=CveVerdict, name="cve_verdict"
        )
    except LlmUnavailableError:
        return JudgeOutcome(key, None, None, None, None, "llm_unavailable")
    except LlmOutputError as exc:
        return JudgeOutcome(key, None, None, str(exc)[:300], None, "invalid_output")
    verdict = result.value
    if verdict.verdict == "unknown":
        return JudgeOutcome(key, "unknown", None, verdict.justification, result.model, "unknown")
    return JudgeOutcome(
        key,
        verdict.verdict,
        _probability(verdict.applicability_probability),
        verdict.justification,
        result.model,
        "judged",
    )


def priority(finding: Finding) -> tuple[int, Decimal, Decimal]:
    """Judge the most urgent findings first when ``LLM_JUDGE_MAX_FINDINGS`` caps the run."""
    kev = 0 if finding.kev and finding.kev.in_kev else 1
    epss = -(finding.epss or Decimal(0))
    cvss = -max((c.base_score or Decimal(0) for c in finding.cvss), default=Decimal(0))
    return kev, epss, cvss

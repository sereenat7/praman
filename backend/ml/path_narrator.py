"""Plain-language explanation of an attack path (PRD T4.2).

The Private-VPC LLM is given only the path's facts (asset names, link kinds, evidence text,
confidences) and returns a schema-validated narrative. If the LLM is unreachable, returns
invalid output, or does not describe every hop, a deterministic narrative built from the same
facts is used instead. Either way the result says which produced it, and nothing here
changes a tier or suppresses a finding.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from pydantic import BaseModel, ConfigDict, Field

from ml.llm_client import LlmOutputError, LlmUnavailableError, PrivateLlmClient
from risk.scoring import PathStep

SYSTEM_PROMPT = """You explain an attack path to a bank security analyst in plain language.
Use only the supplied hops: do not add systems, vulnerabilities or steps that are not listed.
Write one short sentence per hop, in order, then a one or two sentence summary. Return JSON."""


class PathNarrative(BaseModel):
    model_config = ConfigDict(extra="forbid")

    summary: str = Field(min_length=20, max_length=1200)
    steps: list[str] = Field(min_length=1, max_length=12)


@dataclass(frozen=True)
class Narration:
    summary: str
    steps: tuple[str, ...]
    generated_by: str
    """``llm`` or ``rule``."""
    model: str | None = None


def _describe(step: PathStep) -> str:
    return (
        f"{step.src} can reach {step.dst} through a {step.kind} link "
        f"(confidence {step.confidence:.2f}): {step.evidence}"
    )


def fallback(entry: str, path: Sequence[PathStep]) -> Narration:
    steps = tuple(_describe(step) for step in path)
    if not path:
        return Narration(f"{entry} has no recorded onward path.", (), "rule")
    target = path[-1].dst
    summary = (
        f"An attacker who reaches {entry} can follow {len(path)} documented link"
        f"{'' if len(path) == 1 else 's'} to {target}."
    )
    return Narration(summary, steps, "rule")


async def narrate(
    client: PrivateLlmClient | None, entry: str, path: Sequence[PathStep]
) -> Narration:
    if client is None or not path:
        return fallback(entry, path)
    facts = "\n".join(f"{i}. {_describe(step)}" for i, step in enumerate(path, start=1))
    try:
        result = await client.structured(
            system=SYSTEM_PROMPT,
            user=f"Entry point: {entry}\nHops:\n{facts}",
            schema=PathNarrative,
            name="path_narrative",
        )
    except (LlmUnavailableError, LlmOutputError):
        return fallback(entry, path)
    narrative = result.value
    if len(narrative.steps) != len(path):
        return fallback(entry, path)
    return Narration(narrative.summary, tuple(narrative.steps), "llm", result.model)

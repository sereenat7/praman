"""Private-VPC compensating-control drafts for findings without a complete fix."""

from __future__ import annotations

from dataclasses import dataclass

from pydantic import BaseModel, ConfigDict, Field

from ml.llm_client import LlmOutputError, LlmUnavailableError, PrivateLlmClient
from vuln.models import Finding, FindingKind

SYSTEM_PROMPT = """Draft practical compensating controls for a security analyst to review.
Do not claim a finding is fixed, suppress it, or change its severity. Use only the supplied
finding facts, avoid destructive steps, and return concise actionable controls as JSON."""


class ControlDraft(BaseModel):
    model_config = ConfigDict(extra="forbid")

    controls: list[str] = Field(min_length=1, max_length=6)


@dataclass(frozen=True)
class RemediationDraft:
    controls: tuple[str, ...]
    generated_by: str
    model: str | None


def fallback(finding: Finding) -> RemediationDraft:
    if finding.kind is FindingKind.CVE and finding.fixed_versions:
        controls = (
            "Prioritize upgrading to a vendor-supported fixed version after compatibility testing.",
            "Until upgraded, restrict network access to the affected service and monitor "
            "vendor advisories.",
        )
    elif finding.kind is FindingKind.MALICIOUS_PACKAGE:
        controls = (
            "Quarantine the affected build and prevent the identified package version from "
            "entering new builds.",
            "Trace deployments containing this package and replace it with a verified alternative.",
        )
    elif finding.kind in {FindingKind.IAC_MISCONFIG, FindingKind.MISCONFIG}:
        controls = (
            "Apply the scanner's recommended configuration change and validate it in a "
            "non-production environment.",
            "Restrict exposure of the affected resource until the configuration is corrected.",
        )
    else:
        controls = (
            "Review the evidence and restrict exposure of the affected component while "
            "remediation is assessed.",
            "Track a verified corrective action and retain evidence of the change.",
        )
    return RemediationDraft(controls, "rule", None)


async def draft(client: PrivateLlmClient, finding: Finding) -> RemediationDraft:
    """Return analyst-reviewable controls; private-LLM outages use explicit rule guidance."""
    user = finding.model_dump_json(
        include={
            "kind",
            "identifier",
            "title",
            "asset_fqdn",
            "location",
            "component",
            "severity",
            "fixed_versions",
            "flags",
            "details",
        }
    )
    try:
        result = await client.structured(
            system=SYSTEM_PROMPT, user=user, schema=ControlDraft, name="remediation_controls"
        )
    except (LlmUnavailableError, LlmOutputError):
        return fallback(finding)
    return RemediationDraft(tuple(result.value.controls), "llm", result.model)

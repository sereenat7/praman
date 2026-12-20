"""Response and request models for ``/api/v1``.

They carry human-readable names, evidence and confidence only: no database ids, no Neo4j
element ids. Numbers that must stay exact (Expected Risk and its factors) travel as strings.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class _Out(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Page(_Out):
    type: str
    total: int
    limit: int
    offset: int
    columns: list[str]
    rows: list[dict[str, Any]]


class EvidenceItem(_Out):
    source: str
    kind: str
    value: str
    reference: str | None = None
    observed_at: str | None = None


class FactorView(_Out):
    p_threat: str
    exposure: str
    ai_applicability: str
    p_reach: str
    cvss_be: str
    b_blast: str


class DecisionView(_Out):
    exploitation: str | None
    automatable: str | None
    technical_impact: str | None
    mission_well_being: str | None
    sources: dict[str, str]


class PathStepView(_Out):
    src: str
    dst: str
    kind: str
    confidence: str
    evidence: str


class ScoreView(_Out):
    status: str
    tier: str | None
    shown_risk: int
    raw_risk: str
    risk_without_ai: str
    ai_discounted: bool
    zero_reason: str | None
    flags: list[str]
    factors: FactorView
    decision: DecisionView
    targets: list[str]
    attack_path: list[PathStepView]
    rules_version: str
    rules_sha256: str
    bia_version: str
    scored_at: datetime


class RemediationView(_Out):
    recommended_version: str | None
    controls: list[str]
    generated_by: Literal["llm", "rule"] | None
    model: str | None


class HistoryEvent(_Out):
    state: str
    actor: str
    note: str | None
    at: datetime


class FindingDetail(_Out):
    finding_ref: str
    kind: str
    identifier: str
    title: str
    asset: str
    component: str | None
    confidence: str
    primary_source: str
    duplicate_count: int
    sources: list[str]
    primary_evidence: list[EvidenceItem]
    duplicate_evidence: list[EvidenceItem]
    cvss_vector: str | None
    epss: str | None
    in_kev: bool
    ai_applicability: str | None
    ai_justification: str | None
    vex_draft: dict[str, Any] | None
    vex_history: list[HistoryEvent]
    status_history: list[HistoryEvent]
    score: ScoreView | None
    remediation: RemediationView | None
    badges: dict[str, Any]


class VexRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    state: Literal["not_affected", "fixed", "affected", "under_investigation"]
    justification: str = Field(min_length=5, max_length=2000)


class StatusRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["OPEN", "IN_PROGRESS", "MITIGATED", "RISK_ACCEPTED", "CLOSED"]
    note: str | None = Field(default=None, max_length=2000)


class LeadDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["CORROBORATED", "DISMISSED"]
    note: str | None = Field(default=None, max_length=2000)


class AdvisoryTransition(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["OPEN", "IN_PROGRESS", "VENDOR_FIXED", "MITIGATED", "RISK_ACCEPTED", "CLOSED"]
    note: str | None = Field(default=None, max_length=2000)


class EnvFeedbackRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    fqdn: str = Field(min_length=3, max_length=253)
    environment: Literal["Prod", "UAT", "QA", "Dev", "Test", "Sandbox"]


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    domains: list[str] = Field(min_length=1, max_length=20)
    passive_sources: bool = True
    lab_hosts_from_cmdb: bool = False


class ScanStarted(_Out):
    workflow_ref: str
    domains: list[str]
    mode: str


class Ack(_Out):
    ok: bool = True
    detail: str

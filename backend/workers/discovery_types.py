"""Payloads exchanged between ``DiscoveryWorkflow`` and its activities.

Large intermediate data (host observations, captured pages) never travels
through Temporal history: activities exchange it through the run's artifact
directory and pass only a :class:`RunRef` and per-step counts.
"""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, field_validator

from adapters.base import normalise_hostname


class _Frozen(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class DiscoveryRequest(_Frozen):
    domains: tuple[str, ...] = Field(min_length=1)
    """Registered domains to discover, e.g. ``("au.bank.in",)``."""
    mode: str = Field(default="A", pattern="^[AB]$")
    passive_sources: bool = True
    """Run BBOT passive + URLScan.io search. False for lab-only runs."""
    lab_hosts_from_cmdb: bool = False
    """Seed hosts from the CMDB entries under ``domains`` (lab scope, Mode A)."""
    actor: str = "scheduler"
    role: str = "system"

    @field_validator("domains")
    @classmethod
    def _hosts(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(normalise_hostname(d) for d in value)


class DiffRequest(_Frozen):
    run: RunRef
    failed_steps: tuple[str, ...] = ()
    """Steps that failed in this run; their entities are left out of the diff."""


class RunRef(_Frozen):
    run_id: str
    policy_hash: str
    request: DiscoveryRequest


class StepStatus(StrEnum):
    OK = "ok"
    SKIPPED = "skipped"
    FAILED = "failed"


class StepResult(_Frozen):
    step: str
    status: StepStatus = StepStatus.OK
    counts: dict[str, int] = Field(default_factory=dict)
    notes: tuple[str, ...] = ()


class FinishRequest(_Frozen):
    run: RunRef
    status: str
    steps: tuple[StepResult, ...]
    errors: tuple[str, ...] = ()


class DiscoverySummary(_Frozen):
    run_id: str
    status: str
    steps: tuple[StepResult, ...]
    errors: tuple[str, ...] = ()


DiffRequest.model_rebuild()

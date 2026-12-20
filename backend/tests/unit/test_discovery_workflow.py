"""DiscoveryWorkflow orchestration in Temporal's time-skipping test environment.

Activities are stubs registered under the production names, so these tests
cover ordering, policy-violation handling and partial failure, not the work.
"""

from __future__ import annotations

import uuid

import pytest
from temporalio import activity
from temporalio.contrib.pydantic import pydantic_data_converter
from temporalio.exceptions import ApplicationError
from temporalio.testing import WorkflowEnvironment
from temporalio.worker import Worker

from workers.discovery_types import (
    DiffRequest,
    DiscoveryRequest,
    DiscoverySummary,
    FinishRequest,
    RunRef,
    StepResult,
    StepStatus,
)
from workers.workflows import DiscoveryWorkflow

DIFF_REQUESTS: list[DiffRequest] = []
QUEUE = "test-discovery"


def make_activities(
    *, fail: str | None = None, violation: bool = False
) -> tuple[list[object], list[str], list[FinishRequest]]:
    calls: list[str] = []
    DIFF_REQUESTS.clear()
    finished: list[FinishRequest] = []

    @activity.defn(name="discovery.start_run")
    async def start_run(request: DiscoveryRequest) -> RunRef:
        calls.append("start_run")
        return RunRef(run_id=str(uuid.uuid4()), policy_hash="h" * 64, request=request)

    def step(name: str):  # type: ignore[no-untyped-def]
        @activity.defn(name=f"discovery.{name}")
        async def run(ref: RunRef) -> StepResult:
            calls.append(name)
            if violation and name == "passive_sources":
                raise ApplicationError("blocked", type="PolicyViolation", non_retryable=True)
            if fail == name:
                raise ApplicationError(f"{name} broke", non_retryable=True)
            return StepResult(step=name, counts={"n": 1})

        return run

    @activity.defn(name="vulnerability.scan")
    async def vulnerability_scan(ref: RunRef) -> StepResult:
        calls.append("vulnerability")
        if fail == "vulnerability":
            raise ApplicationError("vulnerability broke", non_retryable=True)
        return StepResult(step="vulnerability", counts={"n": 1})

    @activity.defn(name="intelligence.collect")
    async def intelligence_collect(ref: RunRef) -> StepResult:
        calls.append("intelligence")
        if fail == "intelligence":
            raise ApplicationError("intelligence broke", non_retryable=True)
        return StepResult(step="intelligence", counts={"n": 1})

    @activity.defn(name="risk.score")
    async def risk_score(ref: RunRef) -> StepResult:
        calls.append("risk_scoring")
        if fail == "risk_scoring":
            raise ApplicationError("scoring broke", non_retryable=True)
        return StepResult(step="risk_scoring", counts={"n": 1})

    @activity.defn(name="snapshots.diff")
    async def snapshot_diff(request: DiffRequest) -> StepResult:
        calls.append("snapshot_diff")
        DIFF_REQUESTS.append(request)
        return StepResult(step="snapshot_diff", counts={"n": 1})

    @activity.defn(name="discovery.finish_run")
    async def finish_run(finish: FinishRequest) -> None:
        calls.append("finish_run")
        finished.append(finish)

    acts: list[object] = [
        start_run,
        *(
            step(n)
            for n in (
                "passive_sources",
                "collect_captures",
                "map_assets",
                "fingerprint_tech",
                "inventory_apis",
            )
        ),
        vulnerability_scan,
        intelligence_collect,
        risk_score,
        snapshot_diff,
        finish_run,
    ]
    return acts, calls, finished


@pytest.fixture
async def env() -> WorkflowEnvironment:  # type: ignore[misc]
    try:
        environment = await WorkflowEnvironment.start_time_skipping(
            data_converter=pydantic_data_converter
        )
    except Exception as exc:  # pragma: no cover - environment-dependent
        pytest.skip(f"Temporal test server unavailable: {exc}")
    yield environment
    await environment.shutdown()


async def _run(env: WorkflowEnvironment, acts: list[object]) -> DiscoverySummary:
    async with Worker(env.client, task_queue=QUEUE, workflows=[DiscoveryWorkflow], activities=acts):  # type: ignore[arg-type]
        result = await env.client.execute_workflow(
            DiscoveryWorkflow.run,
            DiscoveryRequest(
                domains=("labbank.local",), passive_sources=False, lab_hosts_from_cmdb=True
            ),
            id=f"wf-{uuid.uuid4()}",
            task_queue=QUEUE,
        )
    return DiscoverySummary.model_validate(result)


async def test_happy_path_runs_every_step_in_order(env: WorkflowEnvironment) -> None:
    acts, calls, finished = make_activities()
    summary = await _run(env, acts)
    assert summary.status == "COMPLETED"
    assert calls == [
        "start_run",
        "passive_sources",
        "collect_captures",
        "map_assets",
        "fingerprint_tech",
        "inventory_apis",
        "vulnerability",
        "intelligence",
        "risk_scoring",
        "snapshot_diff",
        "finish_run",
    ]
    assert finished[0].status == "COMPLETED"


async def test_policy_violation_blocks_run(env: WorkflowEnvironment) -> None:
    acts, calls, finished = make_activities(violation=True)
    summary = await _run(env, acts)
    assert summary.status == "BLOCKED_BY_POLICY"
    assert calls == ["start_run", "passive_sources", "finish_run"]
    assert "PolicyViolation" in summary.errors[0] or "blocked" in summary.errors[0]
    assert finished[0].status == "BLOCKED_BY_POLICY"


async def test_failed_analysis_step_is_partial_and_others_continue(
    env: WorkflowEnvironment,
) -> None:
    acts, calls, finished = make_activities(fail="fingerprint_tech")
    summary = await _run(env, acts)
    assert summary.status == "PARTIAL"
    assert "inventory_apis" in calls
    failed = [s for s in summary.steps if s.status is StepStatus.FAILED]
    assert [s.step for s in failed] == ["fingerprint_tech"]
    assert summary.errors[0].startswith("discovery.fingerprint_tech")
    assert finished[0].status == "PARTIAL"


async def test_failed_step_is_passed_to_the_diff_so_it_cannot_report_phantom_removals(
    env: WorkflowEnvironment,
) -> None:
    acts, calls, _ = make_activities(fail="vulnerability")
    summary = await _run(env, acts)
    assert summary.status == "PARTIAL"
    assert calls[-2:] == ["snapshot_diff", "finish_run"]
    assert DIFF_REQUESTS[-1].failed_steps == ("scan",)

"""Temporal workflows (L0 orchestration).

``DiscoveryWorkflow`` runs Phases 3-6 end to end::

    start_run -> passive_sources -> collect_captures -> map_assets
              -> fingerprint_tech -> inventory_apis -> vulnerability.scan
              -> intelligence.collect -> risk.score -> snapshots.diff -> finish_run

* A TARGET_POLICY violation is never retried: the run ends ``BLOCKED_BY_POLICY``.
* The analysis steps after ``passive_sources`` are independent; if one fails
  after its retries, the others still run and the run ends ``PARTIAL`` with
  the error recorded in ``scan_runs.summary``.
* No step can be skipped by input: the gate is consulted inside the activities.
"""

from __future__ import annotations

from datetime import timedelta

from temporalio import workflow
from temporalio.common import RetryPolicy
from temporalio.exceptions import ActivityError, ApplicationError

with workflow.unsafe.imports_passed_through():
    from workers.discovery_types import (
        DiffRequest,
        DiscoveryRequest,
        DiscoverySummary,
        FinishRequest,
        RunRef,
        StepResult,
        StepStatus,
    )

RETRY = RetryPolicy(
    initial_interval=timedelta(seconds=10),
    backoff_coefficient=2.0,
    maximum_interval=timedelta(minutes=5),
    maximum_attempts=4,
    non_retryable_error_types=["PolicyViolation"],
)
QUICK = timedelta(minutes=2)
ANALYSIS = timedelta(minutes=45)
PASSIVE = timedelta(hours=3)
HEARTBEAT = timedelta(minutes=2)
VULNERABILITY = timedelta(hours=2)

ANALYSIS_STEPS = (
    "discovery.collect_captures",
    "discovery.map_assets",
    "discovery.fingerprint_tech",
    "discovery.inventory_apis",
    "vulnerability.scan",
    "intelligence.collect",
    "risk.score",
    "snapshots.diff",
)


def _policy_violation(err: BaseException) -> bool:
    cause = err.cause if isinstance(err, ActivityError) else err
    return isinstance(cause, ApplicationError) and cause.type == "PolicyViolation"


def _describe(err: BaseException) -> str:
    cause = err.cause if isinstance(err, ActivityError) and err.cause is not None else err
    return f"{type(cause).__name__}: {cause}"


@workflow.defn(name="DiscoveryWorkflow")
class DiscoveryWorkflow:
    @workflow.run
    async def run(self, request: DiscoveryRequest) -> DiscoverySummary:
        run: RunRef = await workflow.execute_activity(
            "discovery.start_run",
            request,
            result_type=RunRef,
            start_to_close_timeout=QUICK,
            retry_policy=RETRY,
        )
        steps: list[StepResult] = []
        errors: list[str] = []
        status = "COMPLETED"

        try:
            steps.append(
                await workflow.execute_activity(
                    "discovery.passive_sources",
                    run,
                    result_type=StepResult,
                    start_to_close_timeout=PASSIVE,
                    heartbeat_timeout=HEARTBEAT,
                    retry_policy=RETRY,
                )
            )
        except ActivityError as err:
            if _policy_violation(err):
                return await self._finish(run, "BLOCKED_BY_POLICY", steps, [_describe(err)])
            return await self._finish(run, "FAILED", steps, [_describe(err)])

        for name in ANALYSIS_STEPS:
            try:
                timeout = (
                    VULNERABILITY
                    if name in {"vulnerability.scan", "intelligence.collect"}
                    else ANALYSIS
                )
                payload: RunRef | DiffRequest = run
                if name == "snapshots.diff":
                    failed = tuple(s.step for s in steps if s.status is StepStatus.FAILED)
                    payload = DiffRequest(run=run, failed_steps=failed)
                steps.append(
                    await workflow.execute_activity(
                        name,
                        payload,
                        result_type=StepResult,
                        start_to_close_timeout=timeout,
                        heartbeat_timeout=HEARTBEAT,
                        retry_policy=RETRY,
                    )
                )
            except ActivityError as err:
                if _policy_violation(err):
                    return await self._finish(run, "BLOCKED_BY_POLICY", steps, [_describe(err)])
                status = "PARTIAL"
                errors.append(f"{name}: {_describe(err)}")
                steps.append(StepResult(step=name.split(".", 1)[1], status=StepStatus.FAILED))

        return await self._finish(run, status, steps, errors)

    async def _finish(
        self, run: RunRef, status: str, steps: list[StepResult], errors: list[str]
    ) -> DiscoverySummary:
        await workflow.execute_activity(
            "discovery.finish_run",
            FinishRequest(run=run, status=status, steps=tuple(steps), errors=tuple(errors)),
            start_to_close_timeout=QUICK,
            retry_policy=RETRY,
        )
        return DiscoverySummary(
            run_id=run.run_id, status=status, steps=tuple(steps), errors=tuple(errors)
        )

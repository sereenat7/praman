from uuid import uuid4
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from temporalio.client import Client
from temporalio.contrib.pydantic import pydantic_data_converter

from app.auth import CurrentUser, require_roles
from app.config import get_settings
from workers.discovery_types import DiscoveryRequest

router = APIRouter(prefix="/scans", tags=["scans"])


class ScanTriggerRequest(BaseModel):
    target_scope: Literal["au.bank.in", "labbank.local"]


@router.post("/trigger", status_code=status.HTTP_202_ACCEPTED)
async def trigger_scan(
    payload: ScanTriggerRequest,
    user: CurrentUser = Depends(require_roles("admin", "analyst")),
) -> dict[str, str | bool]:
    settings = get_settings()

    request = DiscoveryRequest(
        domains=(payload.target_scope,),
        mode=settings.platform_mode,
        passive_sources=True,
        lab_hosts_from_cmdb=False,
        actor=user.subject,
        role=user.role,
    )

    workflow_id = f"praman-scan-{uuid4()}"

    try:
        client = await Client.connect(
            settings.temporal_address,
            namespace=settings.temporal_namespace,
            data_converter=pydantic_data_converter,
        )

        await client.start_workflow(
            "DiscoveryWorkflow",
            request,
            id=workflow_id,
            task_queue=settings.temporal_task_queue,
        )
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Unable to queue scan workflow. Check Temporal connectivity.",
        ) from exc

    return {
        "accepted": True,
        "workflow_id": workflow_id,
        "target_scope": payload.target_scope,
        "status": "QUEUED",
    }

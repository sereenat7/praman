"""Health and platform status endpoints."""

from hashlib import sha256
from pathlib import Path

from fastapi import APIRouter

from app.config import get_settings
from workers.policy_gate import load_target_policy

router = APIRouter(tags=["health"])


@router.get("/health")
async def health() -> dict:
    settings = get_settings()
    policy_path = Path(settings.target_policy_path)
    loaded_policy = load_target_policy(policy_path)

    adapters = [
        {
            "feed": "ASSET_INVENTORY_SOURCE",
            "mode": settings.platform_mode.value,
            "ok": bool(settings.asset_inventory_source),
            "detail": settings.asset_inventory_source,
        },
        {
            "feed": "API_SPEC_SOURCE",
            "mode": settings.platform_mode.value,
            "ok": bool(settings.api_spec_source),
            "detail": settings.api_spec_source,
        },
        {
            "feed": "TRAFFIC_TELEMETRY_SOURCE",
            "mode": settings.platform_mode.value,
            "ok": bool(settings.traffic_telemetry_source),
            "detail": settings.traffic_telemetry_source,
        },
        {
            "feed": "SBOM_SOURCE",
            "mode": settings.platform_mode.value,
            "ok": bool(settings.sbom_source),
            "detail": settings.sbom_source,
        },
        {
            "feed": "CLOUD_INVENTORY_SOURCE",
            "mode": settings.platform_mode.value,
            "ok": bool(settings.cloud_inventory_source),
            "detail": settings.cloud_inventory_source,
        },
        {
            "feed": "AUTH_SSO_INTEGRATION",
            "mode": settings.platform_mode.value,
            "ok": bool(settings.auth_sso_integration),
            "detail": settings.auth_sso_integration,
        },
    ]

    domains = sorted({
        domain
        for scope in loaded_policy.policy.scopes if scope.passive_only
        for domain in scope.domains
    })

    return {
        "status": "healthy" if all(item["ok"] for item in adapters) else "degraded",
        "mode": settings.platform_mode.value,
        "targetScope": ", ".join(domains),
        "passiveOnly": settings.passive_only,
        "policyHashShort": loaded_policy.policy_hash[:8] + "…" + loaded_policy.policy_hash[-4:],
        "adapters": adapters,
    }

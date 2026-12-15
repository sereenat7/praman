"""Adapter registry: ``*_SOURCE`` URIs -> adapter instances, one feed at a time.

Because every feed is resolved independently, any mix of Mode A and Mode B
sources is valid (PRD edge case 5: partial migration). Downstream code receives
an :class:`AdapterSet` and never inspects which mode a feed is in.
"""

from __future__ import annotations

import asyncio
import ssl
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any, Literal, cast

import httpx

from adapters.base import (
    AdapterClass,
    AdapterContext,
    AdapterCredentials,
    AdapterError,
    AdapterErrorCode,
    AdapterHealth,
    AssetRecord,
    BaseAdapter,
    CloudResource,
    CommandRunner,
    Feed,
    IdentityProviderConfig,
    RawApiSpec,
    SbomDocument,
    SourceKind,
    SourceUri,
    SubprocessRunner,
    TrafficEvent,
)
from adapters.mode_a_sim import MODE_A_ADAPTERS
from adapters.mode_b_live import MODE_B_ADAPTERS
from app.config import Settings

REGISTRY: dict[str, AdapterClass] = {
    cls.scheme: cls for cls in (*MODE_A_ADAPTERS, *MODE_B_ADAPTERS)
}

FEED_ENV_VARS: dict[Feed, str] = {
    Feed.ASSET_INVENTORY: "ASSET_INVENTORY_SOURCE",
    Feed.API_SPECS: "API_SPEC_SOURCE",
    Feed.TRAFFIC_TELEMETRY: "TRAFFIC_TELEMETRY_SOURCE",
    Feed.SBOM: "SBOM_SOURCE",
    Feed.CLOUD_INVENTORY: "CLOUD_INVENTORY_SOURCE",
    Feed.IDENTITY_PROVIDER: "AUTH_SSO_INTEGRATION",
}


def schemes_for(feed: Feed) -> list[str]:
    return sorted(scheme for scheme, cls in REGISTRY.items() if cls.feed is feed)


def adapter_for(feed: Feed, raw_uri: str, context: AdapterContext) -> BaseAdapter[Any]:
    """Instantiate the adapter for one feed, validating scheme and feed."""
    source = SourceUri.parse(raw_uri)
    cls = REGISTRY.get(source.scheme)
    env_var = FEED_ENV_VARS[feed]
    if cls is None:
        raise AdapterError(
            AdapterErrorCode.UNSUPPORTED_SOURCE,
            f"{env_var}: unknown scheme {source.scheme!r}; expected one of {schemes_for(feed)}",
        )
    if cls.feed is not feed:
        raise AdapterError(
            AdapterErrorCode.WRONG_FEED,
            f"{env_var}: {source.scheme}:// serves {cls.feed.value}, not {feed.value}",
        )
    return cls(source, context)


@dataclass(frozen=True)
class AdapterSet:
    """The six feeds a scan consumes, whatever mode each one is in."""

    asset_inventory: BaseAdapter[AssetRecord]
    api_specs: BaseAdapter[RawApiSpec]
    traffic_telemetry: BaseAdapter[TrafficEvent]
    sboms: BaseAdapter[SbomDocument]
    cloud_inventory: BaseAdapter[CloudResource]
    identity_provider: BaseAdapter[IdentityProviderConfig]

    def all(self) -> tuple[BaseAdapter[Any], ...]:
        return (
            self.asset_inventory,
            self.api_specs,
            self.traffic_telemetry,
            self.sboms,
            self.cloud_inventory,
            self.identity_provider,
        )

    @property
    def mode_breakdown(self) -> dict[Feed, SourceKind]:
        return {adapter.feed: adapter.source_kind for adapter in self.all()}

    @property
    def effective_mode(self) -> Literal["A", "B", "hybrid"]:
        kinds = set(self.mode_breakdown.values())
        if kinds == {SourceKind.SIM}:
            return "A"
        if kinds == {SourceKind.LIVE}:
            return "B"
        return "hybrid"

    async def health(self) -> list[AdapterHealth]:
        return list(await asyncio.gather(*(adapter.health() for adapter in self.all())))


def credentials_from_settings(settings: Settings) -> AdapterCredentials:
    return AdapterCredentials(
        servicenow_token=settings.servicenow_token,
        netbox_token=settings.netbox_token,
        kong_admin_token=settings.kong_admin_token,
        apigee_access_token=settings.apigee_access_token,
        git_specs_token=settings.git_specs_token,
        waf_stream_token=settings.waf_stream_token,
        dtrack_api_key=settings.dtrack_api_key,
        pixie_api_key=settings.pixie_api_key,
    )


def build_adapter_set(settings: Settings, context: AdapterContext) -> AdapterSet:
    """Resolve all six feeds from settings. Raises :class:`AdapterError` on bad config."""
    return AdapterSet(
        asset_inventory=cast(
            BaseAdapter[AssetRecord],
            adapter_for(Feed.ASSET_INVENTORY, settings.asset_inventory_source, context),
        ),
        api_specs=cast(
            BaseAdapter[RawApiSpec], adapter_for(Feed.API_SPECS, settings.api_spec_source, context)
        ),
        traffic_telemetry=cast(
            BaseAdapter[TrafficEvent],
            adapter_for(Feed.TRAFFIC_TELEMETRY, settings.traffic_telemetry_source, context),
        ),
        sboms=cast(
            BaseAdapter[SbomDocument], adapter_for(Feed.SBOM, settings.sbom_source, context)
        ),
        cloud_inventory=cast(
            BaseAdapter[CloudResource],
            adapter_for(Feed.CLOUD_INVENTORY, settings.cloud_inventory_source, context),
        ),
        identity_provider=cast(
            BaseAdapter[IdentityProviderConfig],
            adapter_for(Feed.IDENTITY_PROVIDER, settings.auth_sso_integration, context),
        ),
    )


def _verify(settings: Settings) -> ssl.SSLContext | bool:
    if settings.adapter_ca_bundle is None:
        return True
    return ssl.create_default_context(cafile=str(settings.adapter_ca_bundle))


@asynccontextmanager
async def adapter_runtime(
    settings: Settings,
    *,
    http: httpx.AsyncClient | None = None,
    runner: CommandRunner | None = None,
) -> AsyncIterator[AdapterSet]:
    """Own the shared HTTP client for the lifetime of a scan step."""
    client = http or httpx.AsyncClient(
        timeout=settings.adapter_http_timeout_seconds,
        verify=_verify(settings),
        follow_redirects=False,
        headers={"User-Agent": "praman-adapters/0.1"},
    )
    context = AdapterContext(
        http=client,
        runner=runner or SubprocessRunner(),
        sim_root=settings.sim_root,
        credentials=credentials_from_settings(settings),
        command_timeout=settings.adapter_command_timeout_seconds,
    )
    try:
        yield build_adapter_set(settings, context)
    finally:
        if http is None:
            await client.aclose()

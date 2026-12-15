"""Mode A adapters: read the Docker simulation dataset under ``sim/``.

They parse exactly the formats the Mode B bank systems emit (CMDB rows,
specs + index, WAF NDJSON, CycloneDX, cloudlist JSON-lines, OIDC discovery),
through the shared functions in :mod:`adapters.normalize`.
"""

from __future__ import annotations

import asyncio
import csv
import io
from collections.abc import AsyncIterator
from pathlib import Path
from typing import ClassVar

from adapters.base import (
    AdapterClass,
    AdapterErrorCode,
    AdapterRecord,
    AssetRecord,
    BaseAdapter,
    CloudResource,
    Feed,
    IdentityProviderConfig,
    RawApiSpec,
    SbomDocument,
    SourceKind,
    TrafficEvent,
)
from adapters.http import get_json
from adapters.normalize import (
    SPECS_INDEX_FILE,
    WAF_DEFAULT_MAP,
    asset_from_row,
    cloud_from_cloudlist,
    idp_from_discovery,
    json_lines,
    sbom_from_cyclonedx,
    specs_from_directory,
    traffic_from_waf,
)

CMDB_CSV_COLUMNS: dict[str, str] = {
    "external_id": "ci_id",
    "fqdn": "fqdn",
    "ip_address": "ip_address",
    "application": "application",
    "business_unit": "business_unit",
    "owner_group": "owner_group",
    "environment": "environment",
    "criticality": "criticality",
    "internet_facing": "internet_facing",
    "lifecycle_status": "lifecycle_status",
}


class _SimFileAdapter[RecordT: AdapterRecord](BaseAdapter[RecordT]):
    source_kind: ClassVar[SourceKind] = SourceKind.SIM

    def _existing(self, *, directory: bool = False) -> Path:
        path = self.sim_path()
        ok = path.is_dir() if directory else path.is_file()
        if not ok:
            kind = "directory" if directory else "file"
            raise self.error(AdapterErrorCode.NOT_FOUND, f"sim {kind} {path} does not exist")
        return path

    async def _read(self, path: Path) -> bytes:
        return await asyncio.to_thread(path.read_bytes)


class SimCsvAssetAdapter(_SimFileAdapter[AssetRecord]):
    """``sim_csv://sim/data/cmdb_assets.csv`` — mock CMDB export."""

    feed = Feed.ASSET_INVENTORY
    scheme = "sim_csv"
    confidence = 0.90

    async def records(self) -> AsyncIterator[AssetRecord]:
        content = (await self._read(self._existing())).decode("utf-8")
        reader = csv.DictReader(io.StringIO(content))
        missing = set(CMDB_CSV_COLUMNS.values()) - set(reader.fieldnames or ())
        if missing:
            raise self.error(
                AdapterErrorCode.MALFORMED_PAYLOAD, f"CMDB CSV is missing columns {sorted(missing)}"
            )
        mapping = self.source.field_map(CMDB_CSV_COLUMNS)
        for row in reader:
            record = asset_from_row(row, mapping, self.provenance(), adapter=self.scheme)
            if record is not None:
                yield record

    async def probe(self) -> str:
        return f"{self._existing().name} readable"


class SimDirApiSpecAdapter(_SimFileAdapter[RawApiSpec]):
    """``sim_dir://sim/specs/`` — OpenAPI/WSDL/GraphQL files listed in ``specs_index.yaml``."""

    feed = Feed.API_SPECS
    scheme = "sim_dir"
    confidence = 1.0

    async def records(self) -> AsyncIterator[RawApiSpec]:
        directory = self._existing(directory=True)
        specs = await asyncio.to_thread(
            specs_from_directory, directory, self.provenance(), adapter=self.scheme
        )
        for spec in specs:
            yield spec

    async def probe(self) -> str:
        directory = self._existing(directory=True)
        if not (directory / SPECS_INDEX_FILE).is_file():
            raise self.error(AdapterErrorCode.NOT_FOUND, f"{SPECS_INDEX_FILE} missing")
        return f"{directory.name}/{SPECS_INDEX_FILE} present"


class SimWafTrafficAdapter(_SimFileAdapter[TrafficEvent]):
    """``sim_waf://sim/logs/waf_access.jsonl`` — synthetic WAF access log (NDJSON)."""

    feed = Feed.TRAFFIC_TELEMETRY
    scheme = "sim_waf"
    confidence = 0.95

    async def records(self) -> AsyncIterator[TrafficEvent]:
        rows = json_lines(await self._read(self._existing()), adapter=self.scheme)
        mapping = self.source.field_map(WAF_DEFAULT_MAP)
        provenance = self.provenance()
        for row in rows:
            yield traffic_from_waf(row, mapping, provenance, adapter=self.scheme)

    async def probe(self) -> str:
        return f"{self._existing().name} readable"


class SimSbomAdapter(_SimFileAdapter[SbomDocument]):
    """``sim_sbom://sim/sboms/`` — CycloneDX JSON files (``*.cdx.json``)."""

    feed = Feed.SBOM
    scheme = "sim_sbom"
    confidence = 1.0

    def _files(self) -> list[Path]:
        return sorted(self._existing(directory=True).glob("*.cdx.json"))

    async def records(self) -> AsyncIterator[SbomDocument]:
        for path in self._files():
            yield sbom_from_cyclonedx(
                await self._read(path), self.provenance(), adapter=self.scheme
            )

    async def probe(self) -> str:
        files = self._files()
        if not files:
            raise self.error(AdapterErrorCode.NOT_FOUND, "no *.cdx.json SBOMs found")
        return f"{len(files)} SBOMs available"


class SimCloudAdapter(_SimFileAdapter[CloudResource]):
    """``sim_cloud://sim/data/cloudlist.json`` — captured cloudlist JSON-lines output."""

    feed = Feed.CLOUD_INVENTORY
    scheme = "sim_cloud"
    confidence = 0.95

    async def records(self) -> AsyncIterator[CloudResource]:
        provenance = self.provenance()
        for row in json_lines(await self._read(self._existing()), adapter=self.scheme):
            yield cloud_from_cloudlist(row, provenance, adapter=self.scheme)

    async def probe(self) -> str:
        return f"{self._existing().name} readable"


class OidcMockAdapter(BaseAdapter[IdentityProviderConfig]):
    """``oidc_mock://http://mock-oidc:8080/labbank`` — navikt mock-oauth2-server issuer."""

    feed = Feed.IDENTITY_PROVIDER
    scheme = "oidc_mock"
    source_kind = SourceKind.SIM
    confidence = 1.0

    def _discovery_url(self) -> str:
        return self.source.url(default_scheme="http", path="/.well-known/openid-configuration")

    async def records(self) -> AsyncIterator[IdentityProviderConfig]:
        document = await get_json(self.context.http, self._discovery_url(), adapter=self.scheme)
        if not isinstance(document, dict):
            raise self.error(AdapterErrorCode.MALFORMED_PAYLOAD, "discovery document not an object")
        yield idp_from_discovery(document, self.provenance(), adapter=self.scheme)

    async def probe(self) -> str:
        async for config in self.records():
            return f"issuer {config.issuer}"
        raise self.error(AdapterErrorCode.MALFORMED_PAYLOAD, "no discovery document")


MODE_A_ADAPTERS: tuple[AdapterClass, ...] = (
    SimCsvAssetAdapter,
    SimDirApiSpecAdapter,
    SimWafTrafficAdapter,
    SimSbomAdapter,
    SimCloudAdapter,
    OidcMockAdapter,
)

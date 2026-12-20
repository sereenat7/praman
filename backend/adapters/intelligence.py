"""Mode A/B adapters for threat leads, code leaks and vendor advisories."""

from __future__ import annotations

import asyncio
import hashlib
import json
import shutil
import tempfile
from collections.abc import Mapping, Sequence
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from adapters.base import (
    AdapterError,
    AdapterErrorCode,
    CommandRunner,
    SourceUri,
)
from app.config import Settings
from intel.third_party import (
    ThreatLead,
    VendorAdvisory,
    VendorCriticality,
    deduplicate_leads,
    parse_csaf_document,
    parse_ransomware_claims,
    parse_status_page,
    parse_stix_bundle,
    parse_trufflehog_json,
    parse_vendor_rss,
)
from workers.policy_gate import AuditSink, PolicyGate

_COMMAND_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


class VendorSource(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str = Field(min_length=1)
    aliases: tuple[str, ...] = ()
    criticality: VendorCriticality
    csaf_source: str | None = None
    rss_source: str | None = None
    status_source: str | None = None


class IntelCollection(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    leads: tuple[ThreatLead, ...]
    advisories: tuple[VendorAdvisory, ...]
    vendors: tuple[VendorSource, ...]
    duplicate_rate: float = Field(ge=0.0, le=1.0)


class ThirdPartyIntelAdapters:
    def __init__(
        self,
        *,
        settings: Settings,
        http: httpx.AsyncClient,
        runner: CommandRunner,
        gate: PolicyGate,
        audit: AuditSink,
        now: datetime,
    ) -> None:
        self.settings = settings
        self.http = http
        self.runner = runner
        self.gate = gate
        self.audit = audit
        self.now = now
        self.allowed_hosts = tuple(
            host.strip().lower().rstrip(".")
            for host in settings.intel_source_allowlist.split(",")
            if host.strip()
        )

    async def collect(self, terms: Sequence[str]) -> IntelCollection:
        catalog = await self._vendor_catalog()
        vendor_terms = (alias for vendor in catalog for alias in (vendor.name, *vendor.aliases))
        all_terms = tuple(dict.fromkeys((*terms, *vendor_terms)))
        leads = await self._stix(all_terms)
        for source in self._source_list(self.settings.ransomware_intel_sources):
            leads.extend(await self._ransomware(source, all_terms))
        for source in self._source_list(self.settings.code_leak_sources):
            leads.extend(await self._leaks(source, all_terms))
        advisories: list[VendorAdvisory] = []
        for vendor in catalog:
            advisories.extend(await self._vendor_advisories(vendor))
        unique_leads, duplicate_rate = deduplicate_leads(leads)
        return IntelCollection(
            leads=tuple(unique_leads),
            advisories=tuple(self._deduplicate_advisories(advisories)),
            vendors=tuple(catalog),
            duplicate_rate=duplicate_rate,
        )

    async def _vendor_catalog(self) -> list[VendorSource]:
        try:
            raw = await asyncio.to_thread(
                self.settings.vendor_catalog_path.read_text, encoding="utf-8"
            )
            payload = json.loads(raw)
            entries = payload["vendors"]
            if not isinstance(entries, list):
                raise TypeError("vendors must be a list")
            return [VendorSource.model_validate(item) for item in entries]
        except (OSError, json.JSONDecodeError, KeyError, TypeError, ValidationError) as exc:
            raise AdapterError(
                AdapterErrorCode.MALFORMED_PAYLOAD,
                "vendor catalog is missing or invalid",
                adapter="vendor_catalog",
            ) from exc

    @staticmethod
    def _source_list(value: str) -> list[str]:
        return [item.strip() for item in value.split(",") if item.strip()]

    def _sim_path(self, source: SourceUri) -> Path:
        sim_root = (self.settings.sim_root / "sim").resolve()
        path = (self.settings.sim_root / source.target).resolve()
        if path != sim_root and sim_root not in path.parents:
            raise AdapterError(
                AdapterErrorCode.PATH_OUTSIDE_SIM_ROOT,
                "simulation source resolves outside SIM_ROOT/sim",
                adapter=source.scheme,
            )
        return path

    async def _authorize(self, url: str, *, method: str = "GET") -> None:
        await self.gate.enforce_intel_feed(
            url,
            allowed_hosts=self.allowed_hosts,
            actor="praman-worker",
            role="system",
            audit=self.audit,
            method=method,
        )

    async def _request(
        self,
        url: str,
        *,
        method: str = "GET",
        json_body: Mapping[str, Any] | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> httpx.Response:
        await self._authorize(url, method=method)
        try:
            response = await self.http.request(method, url, json=json_body, headers=headers)
            response.raise_for_status()
            return response
        except httpx.HTTPError as exc:
            raise AdapterError(
                AdapterErrorCode.UPSTREAM_ERROR,
                "intelligence provider request failed",
                adapter="third_party_intel",
            ) from exc

    async def _stix(self, terms: Sequence[str]) -> list[ThreatLead]:
        source = SourceUri.parse(self.settings.threat_intel_source)
        if source.scheme == "sim_stix":
            payload = await self._read_json(self._sim_path(source), "sim_stix")
        elif source.scheme == "opencti":
            url = source.url(path="")
            objects = await self._opencti_objects(url)
            payload = {"objects": objects}
        elif source.scheme == "taxii":
            payload = await self._taxii_objects(source.url())
        else:
            raise AdapterError(
                AdapterErrorCode.UNSUPPORTED_SOURCE,
                f"unsupported threat-intelligence source {source.scheme!r}",
            )
        if not isinstance(payload, Mapping):
            raise AdapterError(
                AdapterErrorCode.MALFORMED_PAYLOAD, "STIX source did not return an object"
            )
        return parse_stix_bundle(
            payload,
            terms=terms,
            source_ref=source.redacted,
            collected_at=self.now,
        )

    @staticmethod
    async def _read_json(path: Path, adapter: str) -> Any:
        try:
            raw = await asyncio.to_thread(path.read_text, encoding="utf-8")
            return json.loads(raw)
        except (OSError, json.JSONDecodeError) as exc:
            raise AdapterError(
                AdapterErrorCode.MALFORMED_PAYLOAD,
                "source fixture could not be read as JSON",
                adapter=adapter,
            ) from exc

    async def _opencti_objects(self, url: str) -> list[dict[str, Any]]:
        token = self.settings.opencti_api_token
        if token is None or not token.get_secret_value():
            raise AdapterError(
                AdapterErrorCode.MISSING_CREDENTIALS,
                "OPENCTI_API_TOKEN must be configured for OpenCTI",
                adapter="opencti",
            )
        query = """
        query ThreatObjects($after: String) {
          stixDomainObjects(first: 100, after: $after) {
            edges { node { id entity_type name description created modified } }
            pageInfo { hasNextPage endCursor }
          }
        }
        """
        cursor: str | None = None
        objects: list[dict[str, Any]] = []
        while True:
            response = await self._request(
                url,
                method="POST",
                json_body={"query": query, "variables": {"after": cursor}},
                headers={"Authorization": f"Bearer {token.get_secret_value()}"},
            )
            try:
                body = response.json()
                connection = body["data"]["stixDomainObjects"]
                edges = connection["edges"]
                page = [
                    {
                        "id": edge["node"].get("id"),
                        "type": edge["node"].get("entity_type"),
                        "name": edge["node"].get("name"),
                        "description": edge["node"].get("description"),
                        "created": edge["node"].get("created"),
                        "modified": edge["node"].get("modified"),
                    }
                    for edge in edges
                    if isinstance(edge, Mapping) and isinstance(edge.get("node"), Mapping)
                ]
                objects.extend(page)
                page_info = connection["pageInfo"]
            except (ValueError, KeyError, TypeError) as exc:
                raise AdapterError(
                    AdapterErrorCode.MALFORMED_PAYLOAD,
                    "OpenCTI returned an unexpected GraphQL response",
                    adapter="opencti",
                ) from exc
            if not page_info.get("hasNextPage"):
                return objects
            next_cursor = page_info.get("endCursor")
            if not isinstance(next_cursor, str) or not next_cursor or next_cursor == cursor:
                raise AdapterError(
                    AdapterErrorCode.MALFORMED_PAYLOAD,
                    "OpenCTI pagination returned an invalid cursor",
                    adapter="opencti",
                )
            cursor = next_cursor

    async def _taxii_objects(self, url: str) -> Mapping[str, Any]:
        token = self.settings.taxii_api_token
        headers = {"Accept": "application/taxii+json;version=2.1"}
        if token is not None and token.get_secret_value():
            headers["Authorization"] = f"Bearer {token.get_secret_value()}"
        next_token: str | None = None
        objects: list[dict[str, Any]] = []
        for _ in range(100):
            page_url = url
            if next_token:
                separator = "&" if "?" in url else "?"
                page_url = f"{url}{separator}{urlencode({'next': next_token})}"
            response = await self._request(page_url, headers=headers)
            try:
                body = response.json()
            except ValueError as exc:
                raise AdapterError(
                    AdapterErrorCode.MALFORMED_PAYLOAD,
                    "TAXII server returned invalid JSON",
                    adapter="taxii",
                ) from exc
            if not isinstance(body, Mapping) or not isinstance(body.get("objects"), list):
                raise AdapterError(
                    AdapterErrorCode.MALFORMED_PAYLOAD,
                    "TAXII response must contain an objects array",
                    adapter="taxii",
                )
            objects.extend(item for item in body["objects"] if isinstance(item, dict))
            next_value = body.get("next")
            if not next_value:
                return {"objects": objects}
            if not isinstance(next_value, str) or next_value == next_token:
                raise AdapterError(
                    AdapterErrorCode.MALFORMED_PAYLOAD,
                    "TAXII pagination returned an invalid continuation token",
                    adapter="taxii",
                )
            next_token = next_value
        raise AdapterError(
            AdapterErrorCode.MALFORMED_PAYLOAD,
            "TAXII pagination exceeded the 100-page collection limit",
            adapter="taxii",
        )

    async def _ransomware(self, raw_source: str, terms: Sequence[str]) -> list[ThreatLead]:
        source = SourceUri.parse(raw_source)
        if source.scheme == "sim_ransom":
            payload = await self._read_json(self._sim_path(source), source.scheme)
            provider = "sim_ransomware"
            source_ref = source.redacted
        elif source.scheme in {"ransomlook", "ransomwarelive"}:
            url = source.url()
            response = await self._request(url)
            try:
                payload = response.json()
            except ValueError as exc:
                raise AdapterError(
                    AdapterErrorCode.MALFORMED_PAYLOAD,
                    "ransomware provider returned invalid JSON",
                    adapter=source.scheme,
                ) from exc
            provider = source.scheme
            source_ref = url
        else:
            raise AdapterError(
                AdapterErrorCode.UNSUPPORTED_SOURCE,
                f"unsupported ransomware source {source.scheme!r}",
            )
        return parse_ransomware_claims(
            payload,
            provider=provider,
            terms=terms,
            source_ref=source_ref,
            collected_at=self.now,
        )

    async def _leaks(self, raw_source: str, terms: Sequence[str]) -> list[ThreatLead]:
        source = SourceUri.parse(raw_source)
        if source.scheme == "sim_trufflehog":
            source_path = self._sim_path(source)
            output = await self._scan_seeded_repository(source_path)
            source_ref = "simulated-local-git"
        elif source.scheme == "trufflehog_git":
            if self.settings.leak_fingerprint_salt == "praman-mode-a-simulation":
                raise AdapterError(
                    AdapterErrorCode.MISSING_CREDENTIALS,
                    "set a tenant-specific LEAK_FINGERPRINT_SALT for live code-leak sources",
                    adapter="trufflehog_git",
                )
            url = source.url()
            await self._authorize(url)
            parsed = httpx.URL(url)
            if parsed.host != "github.com" or not parsed.path.strip("/"):
                raise AdapterError(
                    AdapterErrorCode.INVALID_SOURCE_URI,
                    "TruffleHog public Git sources must be https://github.com/<owner>/<repo>",
                    adapter="trufflehog_git",
                )
            result = await self.runner.run(
                ("trufflehog", "git", url, "--no-verification", "--json"),
                env={
                    "PATH": _COMMAND_PATH,
                    "GIT_CONFIG_NOSYSTEM": "1",
                    "GIT_TERMINAL_PROMPT": "0",
                },
                timeout_seconds=self.settings.scanner_tool_timeout_seconds,
            )
            if result.returncode != 0:
                raise AdapterError(
                    AdapterErrorCode.COMMAND_FAILED,
                    "TruffleHog failed to scan the configured public repository",
                    adapter="trufflehog",
                )
            output = result.stdout.decode("utf-8", errors="replace")
            source_ref = url
        else:
            raise AdapterError(
                AdapterErrorCode.UNSUPPORTED_SOURCE,
                f"unsupported code-leak source {source.scheme!r}",
            )
        return parse_trufflehog_json(
            output,
            terms=terms,
            source_ref=source_ref,
            collected_at=self.now,
            fingerprint_salt=self.settings.leak_fingerprint_salt,
        )

    async def _scan_seeded_repository(self, source_path: Path) -> str:
        if not await asyncio.to_thread(source_path.is_dir):
            raise AdapterError(
                AdapterErrorCode.NOT_FOUND,
                "seeded TruffleHog repository fixture directory is missing",
                adapter="sim_trufflehog",
            )
        with tempfile.TemporaryDirectory(prefix="praman-phase5-leak-") as directory:
            repository = Path(directory) / "seed"
            await asyncio.to_thread(shutil.copytree, source_path, repository)
            commands = (
                ("git", "init", "--quiet", str(repository)),
                ("git", "-C", str(repository), "add", "--all"),
                (
                    "git",
                    "-C",
                    str(repository),
                    "-c",
                    "user.name=Praman Simulation",
                    "-c",
                    "user.email=praman-simulation@localhost",
                    "commit",
                    "--quiet",
                    "-m",
                    "seeded simulation fixture",
                ),
            )
            for argv in commands:
                result = await self.runner.run(
                    argv,
                    env={
                        "PATH": _COMMAND_PATH,
                        "HOME": directory,
                        "GIT_CONFIG_NOSYSTEM": "1",
                        "GIT_TERMINAL_PROMPT": "0",
                    },
                    timeout_seconds=self.settings.adapter_command_timeout_seconds,
                )
                if result.returncode != 0:
                    raise AdapterError(
                        AdapterErrorCode.COMMAND_FAILED,
                        "could not prepare the local TruffleHog simulation repository",
                        adapter="sim_trufflehog",
                    )
            result = await self.runner.run(
                (
                    "trufflehog",
                    "git",
                    repository.as_uri(),
                    "--no-verification",
                    "--json",
                ),
                env={
                    "PATH": _COMMAND_PATH,
                    "HOME": directory,
                    "GIT_CONFIG_NOSYSTEM": "1",
                    "GIT_TERMINAL_PROMPT": "0",
                },
                timeout_seconds=self.settings.scanner_tool_timeout_seconds,
            )
            if result.returncode != 0:
                raise AdapterError(
                    AdapterErrorCode.COMMAND_FAILED,
                    "TruffleHog failed to scan the local simulation repository",
                    adapter="trufflehog",
                )
            return result.stdout.decode("utf-8", errors="replace")

    async def _vendor_advisories(self, vendor: VendorSource) -> list[VendorAdvisory]:
        advisories: list[VendorAdvisory] = []
        if vendor.csaf_source:
            advisories.extend(await self._csaf(vendor, vendor.csaf_source))
        if vendor.rss_source:
            advisories.extend(await self._rss(vendor, vendor.rss_source))
        if vendor.status_source:
            advisories.extend(await self._status(vendor, vendor.status_source))
        return advisories

    async def _status(self, vendor: VendorSource, raw_source: str) -> list[VendorAdvisory]:
        source = SourceUri.parse(raw_source)
        if source.scheme == "sim_status":
            payload = await self._read_json(self._sim_path(source), source.scheme)
            source_ref = source.redacted
        elif source.scheme == "statuspage":
            url = source.url()
            response = await self._request(url, headers={"Accept": "application/json"})
            try:
                payload = response.json()
            except ValueError as exc:
                raise AdapterError(
                    AdapterErrorCode.MALFORMED_PAYLOAD,
                    "vendor status page returned invalid JSON",
                    adapter="status_page",
                ) from exc
            source_ref = url
        else:
            raise AdapterError(
                AdapterErrorCode.UNSUPPORTED_SOURCE,
                f"unsupported vendor status source {source.scheme!r}",
            )
        return parse_status_page(
            payload,
            vendor=vendor.name,
            criticality=vendor.criticality,
            source_ref=source_ref,
            collected_at=self.now,
        )

    async def _csaf(self, vendor: VendorSource, raw_source: str) -> list[VendorAdvisory]:
        source = SourceUri.parse(raw_source)
        if source.scheme == "sim_csaf":
            path = self._sim_path(source)
            if not await asyncio.to_thread(path.exists):
                raise AdapterError(
                    AdapterErrorCode.NOT_FOUND,
                    "CSAF simulation fixture is missing",
                    adapter="sim_csaf",
                )
            files = await asyncio.to_thread(
                lambda: [path] if path.is_file() else sorted(path.glob("*.json"))
            )
            advisories: list[VendorAdvisory] = []
            for file in files:
                document = await self._read_json(file, source.scheme)
                if not isinstance(document, Mapping) or not isinstance(
                    document.get("document"), Mapping
                ):
                    continue
                content = await asyncio.to_thread(file.read_bytes)
                digest = hashlib.sha256(content).hexdigest()
                checksum = file.with_suffix(file.suffix + ".sha256")
                expected = ""
                if await asyncio.to_thread(checksum.exists):
                    raw_checksum = await asyncio.to_thread(checksum.read_text, encoding="ascii")
                    checksum_parts = raw_checksum.strip().split()
                    expected = checksum_parts[0] if checksum_parts else ""
                advisories.append(
                    parse_csaf_document(
                        document,
                        vendor=vendor.name,
                        criticality=vendor.criticality,
                        source_ref=file.name,
                        collected_at=self.now,
                        signature_valid=False,
                        hash_valid=bool(expected and digest == expected),
                    )
                )
            return advisories
        if source.scheme != "csaf":
            raise AdapterError(
                AdapterErrorCode.UNSUPPORTED_SOURCE,
                f"unsupported CSAF source {source.scheme!r}",
            )
        provider = source.target.strip("/")
        if not provider or "/" in provider or "@" in provider:
            raise AdapterError(
                AdapterErrorCode.INVALID_SOURCE_URI,
                "CSAF provider source must be a host name",
                adapter="csaf",
            )
        await self._authorize(f"https://{provider}")
        with tempfile.TemporaryDirectory(prefix="praman-csaf-") as directory:
            result = await self.runner.run(
                (
                    "csaf_downloader",
                    "--trusted_only",
                    "--directory",
                    directory,
                    provider,
                ),
                env={"PATH": _COMMAND_PATH, "HOME": directory},
                timeout_seconds=self.settings.scanner_tool_timeout_seconds,
            )
            if result.returncode != 0:
                raise AdapterError(
                    AdapterErrorCode.UPSTREAM_ERROR,
                    "gocsaf downloader failed to retrieve trusted advisories",
                    adapter="csaf",
                )
            advisories = []
            files = await asyncio.to_thread(lambda: sorted(Path(directory).rglob("*.json")))
            for file in files:
                document = await self._read_json(file, "csaf")
                if isinstance(document, Mapping) and isinstance(document.get("document"), Mapping):
                    advisories.append(
                        parse_csaf_document(
                            document,
                            vendor=vendor.name,
                            criticality=vendor.criticality,
                            source_ref=f"https://{provider}",
                            collected_at=self.now,
                            signature_valid=True,
                            hash_valid=True,
                        )
                    )
            return advisories

    async def _rss(self, vendor: VendorSource, raw_source: str) -> list[VendorAdvisory]:
        source = SourceUri.parse(raw_source)
        if source.scheme == "sim_rss":
            try:
                content = await asyncio.to_thread(self._sim_path(source).read_bytes)
            except OSError as exc:
                raise AdapterError(
                    AdapterErrorCode.NOT_FOUND,
                    "vendor RSS simulation fixture could not be read",
                    adapter="sim_rss",
                ) from exc
            source_ref = source.redacted
        elif source.scheme == "rss":
            url = source.url()
            response = await self._request(url)
            content = response.content
            source_ref = url
        else:
            raise AdapterError(
                AdapterErrorCode.UNSUPPORTED_SOURCE,
                f"unsupported vendor RSS source {source.scheme!r}",
            )
        return parse_vendor_rss(
            content,
            vendor=vendor.name,
            criticality=vendor.criticality,
            source_ref=source_ref,
            collected_at=self.now,
        )

    @staticmethod
    def _deduplicate_advisories(
        advisories: Sequence[VendorAdvisory],
    ) -> list[VendorAdvisory]:
        selected: dict[str, VendorAdvisory] = {}
        for advisory in advisories:
            selected.setdefault(advisory.dedup_key, advisory)
        return [selected[key] for key in sorted(selected)]

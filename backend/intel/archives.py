"""Captured HTTP responses for offline fingerprinting (T1.1 portals, T1.2 TLS, T3.1).

For passive-only scopes praman never requests the target itself. Instead it reads
what third parties already captured:

* **urlscan.io**: ``/api/v1/search`` (search only; submissions are refused by the
  gate), then the stored result (headers, TLS, script list), DOM and script
  bodies of each scan;
* **Wayback Machine**: the CDX index and the raw ``id_`` capture, whose
  ``x-archive-orig-*`` headers carry the original response headers.

Every request goes through :func:`archive_get`, which only talks to the archive
hosts and never follows redirects. That is a code-level guarantee for PRD AC-1:
no packet from these clients can reach a bank host.

For the lab scope only, :func:`lab_fetch` lets praman fetch pages itself after the
caller has passed ``PolicyGate.enforce_http_fetch``.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final
from urllib.parse import quote, urlsplit

import httpx
from pydantic import AwareDatetime, BaseModel, ConfigDict

from adapters.base import AdapterError, AdapterErrorCode, normalise_hostname
from intel.models import ArchivedScript, CapturedResponse, Evidence, TlsCertificate

URLSCAN_HOST: Final = "urlscan.io"
WAYBACK_HOST: Final = "web.archive.org"
ARCHIVE_HOSTS: Final = frozenset({URLSCAN_HOST, WAYBACK_HOST})

MAX_BODY_CHARS: Final = 400_000
MAX_SCRIPTS_PER_CAPTURE: Final = 15
MAX_SCRIPT_CHARS: Final = 600_000


class ArchiveHostError(AdapterError):
    """A request to a non-archive host was attempted. Always a programming error."""


async def archive_get(
    http: httpx.AsyncClient, url: str, *, headers: Mapping[str, str] | None = None
) -> httpx.Response:
    host = urlsplit(url).hostname
    if urlsplit(url).scheme != "https" or host not in ARCHIVE_HOSTS:
        raise ArchiveHostError(
            AdapterErrorCode.INVALID_SOURCE_URI,
            f"archive client refused non-archive URL {url!r}",
            adapter="archives",
        )
    try:
        response = await http.get(url, headers=dict(headers or {}), follow_redirects=False)
    except httpx.HTTPError as exc:
        raise AdapterError(
            AdapterErrorCode.UNAVAILABLE, f"{host}: {exc}", adapter="archives"
        ) from exc
    if response.status_code == 429 or response.status_code >= 500:
        raise AdapterError(
            AdapterErrorCode.UPSTREAM_ERROR,
            f"{host} answered {response.status_code}",
            adapter="archives",
        )
    return response


# --------------------------------------------------------------------------- urlscan.io


class UrlscanHit(BaseModel):
    """One existing public urlscan.io scan (search result)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    uuid: str
    url: str
    fqdn: str
    scanned_at: AwareDatetime
    ip: str | None
    asn: str | None
    asn_name: str | None
    server: str | None
    status: int | None
    title: str | None
    tls: TlsCertificate | None
    result_api: str


def parse_urlscan_search(payload: Mapping[str, Any]) -> list[UrlscanHit]:
    hits: list[UrlscanHit] = []
    for item in payload.get("results") or []:
        if not isinstance(item, Mapping):
            continue
        task = item.get("task") or {}
        page = item.get("page") or {}
        uuid = str(item.get("_id") or "")
        url = str(page.get("url") or task.get("url") or "")
        domain = str(page.get("domain") or task.get("domain") or "")
        when = _iso(task.get("time"))
        if not uuid or not url or not domain or when is None:
            continue
        try:
            fqdn = normalise_hostname(domain)
        except ValueError:
            continue
        hits.append(
            UrlscanHit(
                uuid=uuid,
                url=url,
                fqdn=fqdn,
                scanned_at=when,
                ip=_opt(page.get("ip")),
                asn=_opt(page.get("asn")),
                asn_name=_opt(page.get("asnname")),
                server=_opt(page.get("server")),
                status=_int(page.get("status")),
                title=_opt(page.get("title")),
                tls=_urlscan_tls(page, fqdn),
                result_api=f"https://{URLSCAN_HOST}/api/v1/result/{uuid}/",
            )
        )
    return hits


def _urlscan_tls(page: Mapping[str, Any], fqdn: str) -> TlsCertificate | None:
    issuer = _opt(page.get("tlsIssuer"))
    valid_from = _iso(page.get("tlsValidFrom"))
    days = _int(page.get("tlsValidDays"))
    if issuer is None and valid_from is None:
        return None
    not_after = None
    if valid_from is not None and days is not None:
        from datetime import timedelta

        not_after = valid_from + timedelta(days=days)
    return TlsCertificate(
        subject_cn=fqdn,
        issuer=issuer,
        not_before=valid_from,
        not_after=not_after,
        source="urlscan:page",
    )


async def urlscan_search(
    http: httpx.AsyncClient, domain: str, *, api_key: str | None, size: int = 100
) -> list[UrlscanHit]:
    """Existing public scans of ``domain`` and its subdomains (read-only)."""
    query = quote(f"domain:{normalise_hostname(domain)}")
    url = f"https://{URLSCAN_HOST}/api/v1/search/?q={query}&size={size}"
    response = await archive_get(http, url, headers=_urlscan_headers(api_key))
    if response.status_code == 401:
        raise AdapterError(AdapterErrorCode.UNAUTHORIZED, "urlscan.io rejected the API key")
    if response.status_code != 200:
        raise AdapterError(
            AdapterErrorCode.UPSTREAM_ERROR, f"urlscan.io search answered {response.status_code}"
        )
    return parse_urlscan_search(response.json())


def capture_from_urlscan_result(
    hit: UrlscanHit, result: Mapping[str, Any], dom: str | None, scripts: Mapping[str, str]
) -> CapturedResponse:
    """Main document headers, DOM and script bodies of one stored urlscan.io scan."""
    data = result.get("data") or {}
    requests = data.get("requests") or []
    headers: dict[str, str] = {}
    status: int | None = hit.status
    script_refs: list[ArchivedScript] = []
    for entry in requests:
        if not isinstance(entry, Mapping):
            continue
        req = (entry.get("request") or {}).get("request") or {}
        resp_wrapper = entry.get("response") or {}
        resp = resp_wrapper.get("response") or {}
        if not headers and str(req.get("url", "")).rstrip("/") == hit.url.rstrip("/"):
            headers = {str(k): str(v) for k, v in (resp.get("headers") or {}).items()}
            status = _int(resp.get("status")) or status
        rtype = (entry.get("request") or {}).get("type")
        if rtype == "Script" and len(script_refs) < MAX_SCRIPTS_PER_CAPTURE:
            digest = _opt(resp_wrapper.get("hash"))
            script_url = str(req.get("url") or "")
            if script_url:
                body = scripts.get(digest or "")
                script_refs.append(
                    ArchivedScript(
                        url=script_url,
                        sha256=digest,
                        content=None if body is None else body[:MAX_SCRIPT_CHARS],
                    )
                )
    return CapturedResponse(
        url=hit.url,
        fqdn=hit.fqdn,
        captured_at=hit.scanned_at,
        source="urlscan",
        status=status,
        headers=headers,
        body=(dom or "")[:MAX_BODY_CHARS],
        scripts=tuple(script_refs),
        reference=f"https://{URLSCAN_HOST}/result/{hit.uuid}/",
    )


async def urlscan_capture(
    http: httpx.AsyncClient, hit: UrlscanHit, *, api_key: str | None
) -> CapturedResponse | None:
    headers = _urlscan_headers(api_key)
    result = await archive_get(http, hit.result_api, headers=headers)
    if result.status_code == 404:
        return None
    payload = result.json()
    dom_resp = await archive_get(http, f"https://{URLSCAN_HOST}/dom/{hit.uuid}/", headers=headers)
    dom = dom_resp.text if dom_resp.status_code == 200 else None
    scripts: dict[str, str] = {}
    for entry in (payload.get("data") or {}).get("requests") or []:
        if len(scripts) >= MAX_SCRIPTS_PER_CAPTURE:
            break
        if (entry.get("request") or {}).get("type") != "Script":
            continue
        digest = _opt((entry.get("response") or {}).get("hash"))
        if digest and digest not in scripts and all(c in "0123456789abcdef" for c in digest):
            body = await archive_get(
                http, f"https://{URLSCAN_HOST}/responses/{digest}/", headers=headers
            )
            if body.status_code == 200:
                scripts[digest] = body.text
    return capture_from_urlscan_result(hit, payload, dom, scripts)


def urlscan_evidence(hit: UrlscanHit) -> Evidence:
    return Evidence(
        source="urlscan:search",
        kind="archived_scan",
        value=f"{hit.url} status={hit.status} server={hit.server or '-'} ip={hit.ip or '-'}",
        observed_at=hit.scanned_at,
        reference=f"https://{URLSCAN_HOST}/result/{hit.uuid}/",
    )


def _urlscan_headers(api_key: str | None) -> dict[str, str]:
    return {"API-Key": api_key} if api_key else {}


# --------------------------------------------------------------------------- Wayback Machine


@dataclass(frozen=True)
class WaybackSnapshot:
    timestamp: str
    original: str
    fqdn: str

    @property
    def captured_at(self) -> datetime:
        return datetime.strptime(self.timestamp, "%Y%m%d%H%M%S").replace(tzinfo=UTC)

    @property
    def raw_url(self) -> str:
        return f"https://{WAYBACK_HOST}/web/{self.timestamp}id_/{self.original}"


def parse_cdx(rows: Sequence[Sequence[str]], fqdn: str) -> WaybackSnapshot | None:
    """Latest 200 capture from CDX ``output=json`` (first row is the header)."""
    if len(rows) < 2:
        return None
    header = list(rows[0])
    try:
        ts_i, orig_i = header.index("timestamp"), header.index("original")
    except ValueError:
        return None
    latest = max(rows[1:], key=lambda r: r[ts_i])
    return WaybackSnapshot(timestamp=latest[ts_i], original=latest[orig_i], fqdn=fqdn)


async def wayback_capture(http: httpx.AsyncClient, fqdn: str) -> CapturedResponse | None:
    host = normalise_hostname(fqdn)
    cdx = await archive_get(
        http,
        f"https://{WAYBACK_HOST}/cdx/search/cdx?url={quote(host)}/&output=json"
        "&filter=statuscode:200&fl=timestamp,original&limit=-5",
    )
    if cdx.status_code != 200 or not cdx.text.strip():
        return None
    snapshot = parse_cdx(cdx.json(), host)
    if snapshot is None:
        return None
    raw = await archive_get(http, snapshot.raw_url)
    if raw.status_code != 200:
        return None
    return capture_from_wayback(snapshot, dict(raw.headers), raw.text)


def capture_from_wayback(
    snapshot: WaybackSnapshot, headers: Mapping[str, str], body: str
) -> CapturedResponse:
    prefix = "x-archive-orig-"
    original = {
        k.lower()[len(prefix) :]: v for k, v in headers.items() if k.lower().startswith(prefix)
    }
    return CapturedResponse(
        url=snapshot.original,
        fqdn=snapshot.fqdn,
        captured_at=snapshot.captured_at,
        source="wayback",
        status=200,
        headers=original,
        body=body[:MAX_BODY_CHARS],
        reference=f"https://{WAYBACK_HOST}/web/{snapshot.timestamp}/{snapshot.original}",
    )


# --------------------------------------------------------------------------- lab only


async def lab_fetch(http: httpx.AsyncClient, url: str, *, now: datetime) -> CapturedResponse | None:
    """Fetch a lab URL. The caller MUST have passed ``PolicyGate.enforce_http_fetch([url])``."""
    host = urlsplit(url).hostname or ""
    try:
        response = await http.get(url, follow_redirects=False)
    except httpx.HTTPError:
        return None
    return CapturedResponse(
        url=url,
        fqdn=host,
        captured_at=now,
        source="lab_fetch",
        status=response.status_code,
        headers=dict(response.headers),
        body=response.text[:MAX_BODY_CHARS],
        reference=url,
    )


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------- helpers


def _iso(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _opt(value: Any) -> str | None:
    text = str(value).strip() if value is not None else ""
    return text or None


def _int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None

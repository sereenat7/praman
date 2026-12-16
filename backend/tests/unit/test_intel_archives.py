"""Archive clients: urlscan.io search/result/DOM/scripts, Wayback CDX + raw capture.

Every payload is SYNTHETIC (documentation IPs, invented hostnames). The key
property under test is AC-1: these clients cannot reach any host but the archives.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import httpx
import pytest

from adapters.base import AdapterError
from intel.archives import (
    ArchiveHostError,
    archive_get,
    capture_from_wayback,
    parse_cdx,
    parse_urlscan_search,
    urlscan_capture,
    urlscan_evidence,
    urlscan_search,
    wayback_capture,
)

SCRIPT_HASH = "a" * 64
SEARCH: dict[str, Any] = {
    "results": [
        {
            "_id": "11111111-2222-3333-4444-555555555555",
            "task": {"url": "https://portal.au.bank.in/", "time": "2026-11-30T08:00:00.000Z"},
            "page": {
                "url": "https://portal.au.bank.in/",
                "domain": "portal.au.bank.in",
                "ip": "198.51.100.20",
                "asn": "AS64501",
                "asnname": "EXAMPLE-HOSTING",
                "server": "nginx/1.24.0",
                "status": "200",
                "title": "Portal",
                "tlsIssuer": "Example CA",
                "tlsValidFrom": "2026-06-01T00:00:00.000Z",
                "tlsValidDays": 365,
            },
        },
        {"_id": "", "task": {}, "page": {}},
    ]
}
RESULT: dict[str, Any] = {
    "data": {
        "requests": [
            {
                "request": {"type": "Document", "request": {"url": "https://portal.au.bank.in/"}},
                "response": {
                    "hash": "b" * 64,
                    "response": {
                        "status": 200,
                        "headers": {"Server": "nginx/1.24.0", "X-Powered-By": "PHP/8.1.2"},
                    },
                },
            },
            {
                "request": {
                    "type": "Script",
                    "request": {"url": "https://portal.au.bank.in/js/jquery-1.12.4.min.js"},
                },
                "response": {"hash": SCRIPT_HASH, "response": {"status": 200}},
            },
        ]
    }
}


def handler(request: httpx.Request) -> httpx.Response:
    url = str(request.url)
    if request.url.host != "urlscan.io" and request.url.host != "web.archive.org":
        raise AssertionError(f"non-archive request: {url}")
    if "/api/v1/search/" in url:
        assert request.headers.get("API-Key") == "k"
        return httpx.Response(200, json=SEARCH)
    if "/api/v1/result/" in url:
        return httpx.Response(200, json=RESULT)
    if "/dom/" in url:
        return httpx.Response(
            200, text="<html><script src='/js/jquery-1.12.4.min.js'></script></html>"
        )
    if f"/responses/{SCRIPT_HASH}/" in url:
        return httpx.Response(200, text="/*! jQuery v1.12.4 */")
    if "/cdx/search/cdx" in url:
        return httpx.Response(
            200,
            json=[
                ["timestamp", "original"],
                ["20240101000000", "https://portal.au.bank.in/"],
                ["20250601120000", "https://portal.au.bank.in/"],
            ],
        )
    if "id_/" in url:
        return httpx.Response(
            200,
            headers={"x-archive-orig-server": "Apache/2.4.41", "content-type": "text/html"},
            text="<html>old</html>",
        )
    return httpx.Response(404)


@pytest.fixture
async def http() -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


async def test_search_parses_hits_and_tls(http: httpx.AsyncClient) -> None:
    hits = await urlscan_search(http, "au.bank.in", api_key="k")
    assert len(hits) == 1
    hit = hits[0]
    assert hit.fqdn == "portal.au.bank.in"
    assert hit.status == 200
    assert hit.tls is not None
    assert hit.tls.issuer == "Example CA"
    assert hit.tls.not_after == datetime(2027, 6, 1, tzinfo=UTC)
    ev = urlscan_evidence(hit)
    assert ev.reference == "https://urlscan.io/result/11111111-2222-3333-4444-555555555555/"


async def test_capture_collects_headers_dom_and_scripts(http: httpx.AsyncClient) -> None:
    hit = parse_urlscan_search(SEARCH)[0]
    capture = await urlscan_capture(http, hit, api_key=None)
    assert capture is not None
    assert capture.headers["server"] == "nginx/1.24.0"
    assert capture.headers["x-powered-by"] == "PHP/8.1.2"
    assert "<script" in capture.body
    assert capture.scripts[0].content == "/*! jQuery v1.12.4 */"
    assert capture.source == "urlscan"


async def test_wayback_latest_capture_uses_original_headers(http: httpx.AsyncClient) -> None:
    capture = await wayback_capture(http, "portal.au.bank.in")
    assert capture is not None
    assert capture.captured_at == datetime(2025, 6, 1, 12, 0, tzinfo=UTC)
    assert capture.headers == {"server": "Apache/2.4.41"}
    assert capture.reference
    assert capture.reference.startswith("https://web.archive.org/web/2025")


def test_cdx_without_rows() -> None:
    assert parse_cdx([["timestamp", "original"]], "x.example") is None
    assert parse_cdx([["a", "b"], ["1", "2"]], "x.example") is None


@pytest.mark.parametrize(
    "url",
    [
        "https://au.bank.in/",
        "https://portal.au.bank.in/login",
        "http://urlscan.io/api/v1/search/",
        "https://urlscan.io.evil.example/",
    ],
)
async def test_archive_client_refuses_non_archive_urls(http: httpx.AsyncClient, url: str) -> None:
    with pytest.raises(ArchiveHostError):
        await archive_get(http, url)


async def test_archive_client_never_follows_redirects() -> None:
    def redirect(request: httpx.Request) -> httpx.Response:
        if request.url.host != "web.archive.org":
            raise AssertionError("redirect was followed to a non-archive host")
        return httpx.Response(302, headers={"location": "https://au.bank.in/"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(redirect)) as client:
        response = await archive_get(
            client, "https://web.archive.org/web/2025id_/https://au.bank.in/"
        )
    assert response.status_code == 302


async def test_rate_limit_is_retryable_upstream_error() -> None:
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda r: httpx.Response(429))
    ) as client:
        with pytest.raises(AdapterError) as exc:
            await urlscan_search(client, "au.bank.in", api_key=None)
    assert exc.value.retryable


def test_capture_from_wayback_drops_archive_headers() -> None:
    from intel.archives import WaybackSnapshot

    snap = WaybackSnapshot("20250101000000", "https://a.example/", "a.example")
    cap = capture_from_wayback(
        snap, {"x-archive-orig-x-powered-by": "Express", "memento-datetime": "x"}, ""
    )
    assert cap.headers == {"x-powered-by": "Express"}

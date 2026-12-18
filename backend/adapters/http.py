"""HTTP helpers for adapters: error mapping, JSON decoding and pagination-link guards."""

from __future__ import annotations

from collections.abc import AsyncIterator, Mapping
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx

from adapters.base import AdapterError, AdapterErrorCode


def _status_error(response: httpx.Response, *, adapter: str) -> AdapterError:
    status = response.status_code
    if status in (401, 403):
        code = AdapterErrorCode.UNAUTHORIZED
    elif status == 404:
        code = AdapterErrorCode.NOT_FOUND
    elif status == 429 or status >= 500:
        code = AdapterErrorCode.UNAVAILABLE
    else:
        code = AdapterErrorCode.UPSTREAM_ERROR
    # Response bodies may echo request data; only the status is surfaced.
    return AdapterError(
        code,
        f"{response.request.method} {response.request.url.copy_with(query=None)} -> HTTP {status}",
        adapter=adapter,
        details={"status": status},
    )


async def request(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    *,
    adapter: str,
    headers: Mapping[str, str] | None = None,
    params: Mapping[str, str | int] | None = None,
    json: Any = None,
) -> httpx.Response:
    try:
        response = await client.request(method, url, headers=headers, params=params, json=json)
    except httpx.TimeoutException as exc:
        raise AdapterError(
            AdapterErrorCode.UNAVAILABLE, f"timeout calling {url}", adapter=adapter
        ) from exc
    except httpx.TransportError as exc:
        raise AdapterError(
            AdapterErrorCode.UNAVAILABLE,
            f"cannot reach {urlsplit(url).netloc}: {type(exc).__name__}",
            adapter=adapter,
        ) from exc
    if response.status_code >= 400:
        raise _status_error(response, adapter=adapter)
    return response


async def get_json(
    client: httpx.AsyncClient,
    url: str,
    *,
    adapter: str,
    headers: Mapping[str, str] | None = None,
    params: Mapping[str, str | int] | None = None,
) -> Any:
    response = await request(client, "GET", url, adapter=adapter, headers=headers, params=params)
    try:
        return response.json()
    except ValueError as exc:
        raise AdapterError(
            AdapterErrorCode.MALFORMED_PAYLOAD, f"{url} did not return JSON", adapter=adapter
        ) from exc


def same_origin_next(current_url: str, next_url: str | None, *, adapter: str) -> str | None:
    """Resolve a pagination link and refuse to follow it to another host (SSRF guard)."""
    if not next_url:
        return None
    resolved = urljoin(current_url, next_url)
    current, candidate = urlsplit(current_url), urlsplit(resolved)
    if (candidate.scheme, candidate.netloc) != (current.scheme, current.netloc):
        raise AdapterError(
            AdapterErrorCode.UPSTREAM_ERROR,
            f"pagination link points to a different origin ({candidate.netloc})",
            adapter=adapter,
        )
    return resolved


async def stream_lines(
    client: httpx.AsyncClient,
    url: str,
    *,
    adapter: str,
    headers: Mapping[str, str] | None = None,
) -> AsyncIterator[str]:
    """Yield lines from a streaming (NDJSON) HTTP response."""
    try:
        async with client.stream("GET", url, headers=headers) as response:
            if response.status_code >= 400:
                await response.aread()
                raise _status_error(response, adapter=adapter)
            async for line in response.aiter_lines():
                if line.strip():
                    yield line
    except httpx.TimeoutException as exc:
        raise AdapterError(
            AdapterErrorCode.UNAVAILABLE, f"timeout streaming {url}", adapter=adapter
        ) from exc
    except httpx.TransportError as exc:
        raise AdapterError(
            AdapterErrorCode.UNAVAILABLE,
            f"stream from {urlsplit(url).netloc} failed: {type(exc).__name__}",
            adapter=adapter,
        ) from exc

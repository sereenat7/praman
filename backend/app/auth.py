"""OIDC bearer-token validation and role-based access control (Architecture section 5).

Tokens are verified against the issuer's published keys (JWKS) with the expected issuer and
audience. Roles come from the ``roles`` claim (``groups`` is also read) and only ``admin``,
``analyst`` and ``auditor`` are recognised. No token or an invalid one is ``401``; a valid
token without a permitted role is ``403``.
"""

from __future__ import annotations

import time
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass
from enum import StrEnum
from typing import Any
from urllib.parse import urlsplit

import httpx
import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

JWKS_TTL_SECONDS = 300.0
ALGORITHMS = ["RS256", "RS384", "RS512", "ES256", "ES384"]


class Role(StrEnum):
    ADMIN = "admin"
    ANALYST = "analyst"
    AUDITOR = "auditor"


@dataclass(frozen=True)
class Principal:
    subject: str
    name: str
    roles: frozenset[Role]

    @property
    def role_label(self) -> str:
        return ",".join(sorted(r.value for r in self.roles)) or "none"


class AuthError(Exception):
    """The bearer token is missing, malformed, expired or not trusted."""


def oidc_endpoints(
    integration: str, *, issuer_override: str | None = None, jwks_url_override: str | None = None
) -> tuple[str, str]:
    """Resolve the token issuer and JWKS endpoint from integration settings."""
    scheme, sep, rest = integration.partition("://")
    if not sep or scheme not in {"oidc_mock", "oidc_enterprise"} or not urlsplit(rest).hostname:
        raise ValueError(
            "AUTH_SSO_INTEGRATION must be oidc_mock://<issuer> or oidc_enterprise://<issuer>"
        )
    issuer = (issuer_override or rest).rstrip("/")
    jwks_url = jwks_url_override or f"{issuer}/jwks"
    if not urlsplit(issuer).scheme or not urlsplit(issuer).hostname:
        raise ValueError("OIDC_ISSUER must be an absolute URL")
    if not urlsplit(jwks_url).scheme or not urlsplit(jwks_url).hostname:
        raise ValueError("OIDC_JWKS_URL must be an absolute URL")
    return issuer, jwks_url


JwksFetcher = Callable[[], Awaitable[dict[str, Any]]]


class TokenValidator:
    def __init__(
        self,
        *,
        issuers: Iterable[str],
        audience: str,
        fetch_jwks: JwksFetcher,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._issuers = tuple(issuers)
        self._audience = audience
        self._fetch = fetch_jwks
        self._clock = clock
        self._keys: dict[str, Any] = {}
        self._fetched_at = float("-inf")

    async def _key_for(self, kid: str | None) -> Any:
        stale = self._clock() - self._fetched_at > JWKS_TTL_SECONDS
        if stale or (kid is not None and kid not in self._keys):
            document = await self._fetch()
            self._keys = {
                k["kid"]: jwt.PyJWK(k).key for k in document.get("keys", []) if "kid" in k
            }
            self._fetched_at = self._clock()
        if kid is None and len(self._keys) == 1:
            return next(iter(self._keys.values()))
        if kid is None or kid not in self._keys:
            raise AuthError("signing key not found")
        return self._keys[kid]

    async def validate(self, token: str) -> Principal:
        try:
            header = jwt.get_unverified_header(token)
            key = await self._key_for(header.get("kid"))
            claims = jwt.decode(
                token,
                key,
                algorithms=ALGORITHMS,
                audience=self._audience,
                options={"require": ["exp", "iss", "sub"]},
                issuer=list(self._issuers),
            )
        except (jwt.PyJWTError, httpx.HTTPError, KeyError, ValueError) as exc:
            raise AuthError(type(exc).__name__) from exc
        raw: list[Any] = []
        for name in ("roles", "groups"):
            value = claims.get(name)
            raw.extend([value] if isinstance(value, str) else list(value or []))
        roles = frozenset(Role(r) for r in raw if r in {role.value for role in Role})
        return Principal(
            subject=str(claims["sub"]), name=str(claims.get("name", claims["sub"])), roles=roles
        )


_bearer = HTTPBearer(auto_error=False)


async def current_principal(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),  # noqa: B008
) -> Principal:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    try:
        principal: Principal = await request.app.state.validator.validate(credentials.credentials)
    except AuthError as exc:
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "invalid or expired token",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc
    return principal


def require_roles(*allowed: Role) -> Callable[[Principal], Awaitable[Principal]]:
    """Dependency: any authenticated user (no arguments) or one of the named roles."""

    async def dependency(
        principal: Principal = Depends(current_principal),  # noqa: B008
    ) -> Principal:
        if allowed and not (principal.roles & set(allowed)):
            raise HTTPException(
                status.HTTP_403_FORBIDDEN,
                "your role is not permitted to perform this action",
            )
        if not principal.roles:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "no platform role assigned")
        return principal

    return dependency


ANY_ROLE = require_roles()
WRITERS = require_roles(Role.ADMIN, Role.ANALYST)
AUDIT_READERS = require_roles(Role.ADMIN, Role.AUDITOR)

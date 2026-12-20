"""OIDC JWT authentication and role-based access control."""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from typing import Literal

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.config import get_settings

Role = Literal["admin", "analyst", "auditor"]

bearer_scheme = HTTPBearer(auto_error=False)

@dataclass(frozen=True)
class CurrentUser:
    subject: str
    name: str
    role: Role

@lru_cache(maxsize=4)
def _jwks_client(url: str) -> jwt.PyJWKClient:
    return jwt.PyJWKClient(url, cache_keys=True)

async def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> CurrentUser:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Bearer token required",
            headers={"WWW-Authenticate": "Bearer"},
        )

    settings = get_settings()

    try:
        signing_key = _jwks_client(
            settings.oidc_jwks_url
        ).get_signing_key_from_jwt(credentials.credentials)

        claims = jwt.decode(
            credentials.credentials,
            signing_key.key,
            algorithms=["RS256"],
            audience=settings.oidc_audience,
            issuer=settings.oidc_issuer,
            options={"require": ["exp", "iss", "aud", "sub"]},
        )
    except (jwt.PyJWTError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired access token",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    roles = claims.get("roles", [])
    if not isinstance(roles, list):
        raise HTTPException(status_code=403, detail="Invalid role claim")

    role = next((item for item in roles if item in {"admin", "analyst", "auditor"}), None)
    if role is None:
        raise HTTPException(status_code=403, detail="No authorised PRAMAN role")

    return CurrentUser(
        subject=str(claims["sub"]),
        name=str(claims.get("name", claims["sub"])),
        role=role,
    )

def require_roles(*allowed: Role):
    async def check_role(
        user: CurrentUser = Depends(get_current_user),
    ) -> CurrentUser:
        if user.role not in allowed:
            raise HTTPException(status_code=403, detail="Insufficient permissions")
        return user

    return check_role

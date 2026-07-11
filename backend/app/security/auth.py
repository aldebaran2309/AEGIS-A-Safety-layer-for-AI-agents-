"""
Authentication & authorization for AEGIS.

P0 SECURITY FIX (#1 - AuthN/AuthZ + identity-verified approvals):
  - Every protected endpoint requires a valid Bearer token.
  - Tokens are HS256 JWTs carrying a verified `sub` (identity) and `role`.
  - Approver identity for human-consent is taken FROM THE VERIFIED TOKEN,
    never from the request body, so consent cannot be forged by sending
    `{"approver": "anyone", "approved": true}`.
  - RBAC via `require_role(...)`.

IMPLEMENTATION NOTE / PRODUCTION SEAM:
  This module verifies tokens it issued (HS256 shared secret) so the demo is
  self-contained with zero extra dependencies. For production, replace
  `decode_token` with JWKS/asymmetric verification against your IdP
  (Okta / Entra ID / Auth0 / Keycloak) and drop `create_access_token` +
  the dev-login route. The dependency contract (`get_current_principal`,
  `require_role`) stays identical, so endpoints don't change.
"""
import base64
import hmac
import hashlib
import json
import time
from typing import Optional

from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel

from app.shared.config import settings

# auto_error=False so we can return a clean 401 with WWW-Authenticate ourselves.
_bearer = HTTPBearer(auto_error=False)


class Principal(BaseModel):
    """The verified caller identity extracted from a valid token or API key."""
    sub: str
    role: str
    # Multi-tenant scope. Defaults keep single-tenant deployments working and
    # every legacy token/caller is transparently mapped to the default tenant.
    tenant_id: str = settings.DEFAULT_TENANT_ID
    plan: str = "free"
    auth_method: str = "jwt"  # jwt | api_key | dev


# --- minimal, correct HS256 JWT (no external deps) ---

def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def _sign(signing_input: bytes) -> str:
    sig = hmac.new(settings.JWT_SECRET.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return _b64url_encode(sig)


def create_access_token(
    sub: str,
    role: str,
    ttl: Optional[int] = None,
    tenant_id: Optional[str] = None,
    plan: Optional[str] = None,
) -> str:
    now = int(time.time())
    ttl = ttl or settings.ACCESS_TOKEN_TTL
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": sub,
        "role": role,
        "tenant_id": tenant_id or settings.DEFAULT_TENANT_ID,
        "plan": plan or settings.DEFAULT_PLAN,
        "iss": settings.JWT_ISSUER,
        "aud": settings.JWT_AUDIENCE,
        "iat": now,
        "exp": now + ttl,
    }
    segments = [
        _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8")),
        _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8")),
    ]
    signing_input = ".".join(segments).encode("ascii")
    segments.append(_sign(signing_input))
    return ".".join(segments)


def decode_token(token: str) -> dict:
    try:
        header_b64, payload_b64, sig_b64 = token.split(".")
    except ValueError:
        raise HTTPException(status_code=401, detail="Malformed token")

    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    expected_sig = _sign(signing_input)
    # Constant-time comparison defeats signature-timing attacks.
    if not hmac.compare_digest(expected_sig, sig_b64):
        raise HTTPException(status_code=401, detail="Invalid token signature")

    try:
        payload = json.loads(_b64url_decode(payload_b64))
    except Exception:
        raise HTTPException(status_code=401, detail="Malformed token payload")

    now = int(time.time())
    if int(payload.get("exp", 0)) < now:
        raise HTTPException(status_code=401, detail="Token expired")
    if payload.get("iss") != settings.JWT_ISSUER:
        raise HTTPException(status_code=401, detail="Invalid token issuer")
    if payload.get("aud") != settings.JWT_AUDIENCE:
        raise HTTPException(status_code=401, detail="Invalid token audience")
    return payload


# --- FastAPI dependencies ---

def _principal_from_api_key(raw_key: str) -> Optional[Principal]:
    """Resolve a PaaS API key to a tenant-scoped principal. None if not a key."""
    # Imported lazily to avoid a circular import at module load time.
    from app.tenancy import tenant_registry

    record = tenant_registry.resolve_api_key(raw_key)
    if not record:
        return None
    tenant = tenant_registry.get_or_default(record.tenant_id)
    return Principal(
        sub=record.sub,
        role=record.role,
        tenant_id=tenant.tenant_id,
        plan=tenant.plan,
        auth_method="api_key",
    )


def _principal_from_jwt(token: str) -> Principal:
    from app.tenancy import tenant_registry

    payload = decode_token(token)
    sub = payload.get("sub")
    if not sub:
        raise HTTPException(status_code=401, detail="Token missing subject")
    claimed_tenant = payload.get("tenant_id", settings.DEFAULT_TENANT_ID)
    tenant = tenant_registry.get_or_default(claimed_tenant)
    return Principal(
        sub=sub,
        role=payload.get("role", ""),
        tenant_id=tenant.tenant_id,
        plan=payload.get("plan", tenant.plan),
        auth_method="jwt",
    )


async def get_current_principal(
    request: Request,
    creds: Optional[HTTPAuthorizationCredentials] = Depends(_bearer),
) -> Principal:
    # PaaS machine access: X-API-Key header, or an API key sent as the bearer.
    api_key = request.headers.get("X-API-Key", "").strip()
    if not api_key and creds and creds.credentials.startswith("aegis_sk_"):
        api_key = creds.credentials.strip()
    if api_key:
        principal = _principal_from_api_key(api_key)
        if principal is None:
            raise HTTPException(status_code=401, detail="Invalid or revoked API key")
        return principal

    # Human/session access: signed JWT bearer.
    if creds is None or not creds.credentials:
        raise HTTPException(
            status_code=401,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return _principal_from_jwt(creds.credentials)


def require_role(*roles: str):
    """Dependency factory: enforce the caller holds one of `roles`."""
    allowed = set(roles)

    async def _dep(principal: Principal = Depends(get_current_principal)) -> Principal:
        if principal.role not in allowed:
            raise HTTPException(
                status_code=403,
                detail=(
                    f"Role '{principal.role}' is not permitted for this action; "
                    f"requires one of {sorted(allowed)}"
                ),
            )
        return principal

    return _dep


def principal_from_token_value(token: str) -> Optional[Principal]:
    """Decode a raw token (e.g. from a WebSocket query param). None if invalid."""
    try:
        return _principal_from_jwt(token)
    except HTTPException:
        return None

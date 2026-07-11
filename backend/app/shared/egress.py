import ipaddress
from dataclasses import dataclass
from typing import Any, Dict
from urllib.parse import urlparse

from app.shared.config import settings


@dataclass
class EgressDecision:
    allowed: bool
    reason: str
    details: Dict[str, Any]


def _is_loopback(host: str) -> bool:
    h = (host or "").strip().lower()
    if h in {"localhost", "127.0.0.1", "::1"}:
        return True
    try:
        ip = ipaddress.ip_address(h)
        return ip.is_loopback
    except Exception:
        return False


def _is_private_ip(host: str) -> bool:
    h = (host or "").strip().lower()
    try:
        ip = ipaddress.ip_address(h)
        return ip.is_private
    except Exception:
        return False


def evaluate_egress(url: str, purpose: str = "unspecified", strict: bool = False) -> EgressDecision:
    """
    Decide whether an outbound call is permitted.

    strict=True models the *confidential boundary*: only loopback (in-enclave)
    endpoints are ever reachable. Every external LLM host, cloud API, and cloud
    metadata endpoint is denied regardless of the ambient egress configuration.
    This is what the Confidential Compute Sandbox runs under, so its isolation
    guarantee does not depend on how permissively the rest of AEGIS is tuned.
    """
    parsed = urlparse(url or "")
    scheme = (parsed.scheme or "").strip().lower()
    host = (parsed.hostname or "").strip().lower()
    if not scheme or not host:
        return EgressDecision(
            allowed=False,
            reason="EGRESS_URL_INVALID",
            details={"url": url, "purpose": purpose},
        )

    allowed_schemes = {s.strip().lower() for s in settings.TEE_EGRESS_ALLOWED_SCHEMES if s.strip()}
    if allowed_schemes and scheme not in allowed_schemes and not _is_loopback(host):
        return EgressDecision(
            allowed=False,
            reason="EGRESS_SCHEME_DENIED",
            details={"url": url, "purpose": purpose, "scheme": scheme},
        )

    if _is_loopback(host):
        return EgressDecision(
            allowed=True,
            reason="EGRESS_ALLOW_LOOPBACK",
            details={"url": url, "purpose": purpose, "host": host},
        )

    if strict:
        # Confidential mode: nothing beyond the local boundary is reachable.
        return EgressDecision(
            allowed=False,
            reason="EGRESS_CONFIDENTIAL_LOOPBACK_ONLY",
            details={"url": url, "purpose": purpose, "host": host},
        )

    if _is_private_ip(host) and not settings.TEE_EGRESS_ALLOW_PRIVATE_ENDPOINTS:
        return EgressDecision(
            allowed=False,
            reason="EGRESS_PRIVATE_ENDPOINT_DENIED",
            details={"url": url, "purpose": purpose, "host": host},
        )

    allow_hosts = {h.strip().lower() for h in settings.TEE_EGRESS_ALLOWED_HOSTS if h.strip()}
    if settings.TEE_EGRESS_DENY_BY_DEFAULT and host not in allow_hosts:
        return EgressDecision(
            allowed=False,
            reason="EGRESS_DENY_BY_DEFAULT",
            details={"url": url, "purpose": purpose, "host": host},
        )

    return EgressDecision(
        allowed=True,
        reason="EGRESS_ALLOW_POLICY",
        details={"url": url, "purpose": purpose, "host": host},
    )


def assert_egress_allowed(url: str, purpose: str = "unspecified") -> None:
    decision = evaluate_egress(url=url, purpose=purpose)
    if not decision.allowed:
        raise RuntimeError(
            f"Egress blocked ({decision.reason}) for {purpose}: {url}"
        )


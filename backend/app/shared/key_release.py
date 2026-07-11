import base64
import hmac
import hashlib
import json
import secrets
import ssl
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Dict, Optional, Tuple

from app.shared.config import settings
from app.shared.egress import assert_egress_allowed


@dataclass
class KeyReleaseResult:
    ok: bool
    key: bytes
    key_id: str
    source: str
    errors: list[str]
    metadata: Dict[str, Any]


class PolicyBoundKeyBroker:
    """
    Releases encryption keys only when attestation is valid and policy-bound.
    Supports local dev mode and remote KMS/HSM broker mode.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._cache: Dict[str, Any] = {}

    def _decode_key(self, key_b64: str) -> Tuple[Optional[bytes], str]:
        try:
            normalized = (key_b64 or "").strip()
            if not normalized:
                return None, "KEY_DECODE_ERROR"
            padding = "=" * (-len(normalized) % 4)
            key = base64.urlsafe_b64decode((normalized + padding).encode("utf-8"))
            if len(key) != 32:
                return None, "KEY_LENGTH_INVALID"
            return key, ""
        except Exception:
            return None, "KEY_DECODE_ERROR"

    def _b64url_encode(self, raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    def _sign_broker_token(self, attestation_context: Dict[str, Any], request_nonce: str) -> str:
        now = int(time.time())
        ttl = max(30, int(settings.TEE_KEY_BROKER_TOKEN_TTL_SECONDS))
        header = {"alg": "HS256", "typ": "JWT"}
        payload = {
            "iss": settings.TEE_INTERFACE_ID or "aegis-tee",
            "aud": settings.TEE_KEY_BROKER_TOKEN_AUDIENCE or settings.TEE_KEY_RELEASE_AUDIENCE,
            "iat": now,
            "exp": now + ttl,
            "jti": secrets.token_urlsafe(24),
            "nonce": request_nonce,
            "attestation_sha256": attestation_context.get("attestation_sha256", ""),
            "measurement": attestation_context.get("measurement", ""),
            "provider": attestation_context.get("provider", ""),
            "signer": attestation_context.get("signer", ""),
        }
        h = self._b64url_encode(json.dumps(header, separators=(",", ":"), ensure_ascii=True).encode("utf-8"))
        p = self._b64url_encode(json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode("utf-8"))
        signing_input = f"{h}.{p}".encode("ascii")
        sig = hmac.new(settings.JIT_SECRET.encode("utf-8"), signing_input, hashlib.sha256).digest()
        return f"{h}.{p}.{self._b64url_encode(sig)}"

    def _mtls_context(self) -> Tuple[Optional[ssl.SSLContext], Optional[str]]:
        if not settings.TEE_KEY_BROKER_MTLS_ENABLED:
            return None, None
        cert = settings.TEE_KEY_BROKER_CLIENT_CERT_PATH
        key = settings.TEE_KEY_BROKER_CLIENT_KEY_PATH
        if not cert:
            return None, "KEY_BROKER_MTLS_CERT_MISSING"
        if not key:
            return None, "KEY_BROKER_MTLS_KEY_MISSING"
        try:
            context = ssl.create_default_context(purpose=ssl.Purpose.SERVER_AUTH)
            if settings.TEE_KEY_BROKER_CA_BUNDLE_PATH:
                context.load_verify_locations(cafile=settings.TEE_KEY_BROKER_CA_BUNDLE_PATH)
            context.load_cert_chain(certfile=cert, keyfile=key)
            return context, None
        except Exception:
            return None, "KEY_BROKER_MTLS_CONTEXT_ERROR"

    def _cache_key(self, key: bytes, key_id: str, source: str, metadata: Dict[str, Any]) -> None:
        self._cache = {
            "key": key,
            "key_id": key_id,
            "source": source,
            "metadata": dict(metadata or {}),
            "expires_at": int(time.time()) + max(5, int(settings.TEE_KEY_CACHE_TTL_SECONDS)),
        }

    def _get_cached(self) -> Optional[KeyReleaseResult]:
        if not self._cache:
            return None
        if int(self._cache.get("expires_at", 0)) <= int(time.time()):
            self._cache = {}
            return None
        return KeyReleaseResult(
            ok=True,
            key=self._cache["key"],
            key_id=str(self._cache.get("key_id", "")),
            source=str(self._cache.get("source", "cache")),
            errors=[],
            metadata=dict(self._cache.get("metadata", {})),
        )

    def _release_local_env(self) -> KeyReleaseResult:
        key, reason = self._decode_key(settings.TEE_SEAL_KEY_B64)
        if not key:
            return KeyReleaseResult(
                ok=False,
                key=b"",
                key_id=settings.TEE_SEAL_KEY_ID,
                source="local_env",
                errors=[reason or "TEE_SEAL_KEY_MISSING"],
                metadata={},
            )
        return KeyReleaseResult(
            ok=True,
            key=key,
            key_id=settings.TEE_SEAL_KEY_ID,
            source="local_env",
            errors=[],
            metadata={"provider": "local_env"},
        )

    def _release_remote(self, attestation_context: Dict[str, Any]) -> KeyReleaseResult:
        url = (settings.TEE_KEY_BROKER_URL or "").strip()
        if not url:
            return KeyReleaseResult(
                ok=False,
                key=b"",
                key_id="",
                source="remote_policy",
                errors=["KEY_BROKER_URL_MISSING"],
                metadata={},
            )
        try:
            assert_egress_allowed(url, purpose="tee-key-release")
        except Exception as exc:
            return KeyReleaseResult(
                ok=False,
                key=b"",
                key_id="",
                source="remote_policy",
                errors=[f"KEY_BROKER_EGRESS_DENIED:{type(exc).__name__}", str(exc)],
                metadata={},
            )
        mtls_context, mtls_error = self._mtls_context()
        if mtls_error:
            return KeyReleaseResult(
                ok=False,
                key=b"",
                key_id="",
                source="remote_policy",
                errors=[mtls_error],
                metadata={},
            )
        request_nonce = secrets.token_urlsafe(24)
        broker_token = ""
        if settings.TEE_KEY_BROKER_REQUIRE_TOKEN:
            broker_token = self._sign_broker_token(attestation_context, request_nonce)
        payload = {
            "audience": settings.TEE_KEY_RELEASE_AUDIENCE,
            "resource_uri": settings.TEE_KEY_RESOURCE_URI,
            "provider": settings.TEE_KEY_RELEASE_PROVIDER,
            "request_nonce": request_nonce,
            "attestation": {
                "provider": attestation_context.get("provider", ""),
                "measurement": attestation_context.get("measurement", ""),
                "attestation_sha256": attestation_context.get("attestation_sha256", ""),
                "nonce": attestation_context.get("nonce", ""),
                "signer": attestation_context.get("signer", ""),
            },
        }
        headers = {"Content-Type": "application/json"}
        if broker_token:
            headers["X-AEGIS-Attestation-Token"] = broker_token
        if request_nonce:
            headers["X-AEGIS-Request-Nonce"] = request_nonce
        req = urllib.request.Request(
            url=url,
            data=json.dumps(payload, ensure_ascii=True).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        timeout = max(3, int(settings.TEE_KEY_BROKER_TIMEOUT_SECONDS))
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=mtls_context) as resp:
                body = resp.read().decode("utf-8")
            parsed = json.loads(body)
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="ignore")
            return KeyReleaseResult(
                ok=False,
                key=b"",
                key_id="",
                source="remote_policy",
                errors=[f"KEY_BROKER_HTTP_{exc.code}", body[:200]],
                metadata={},
            )
        except Exception as exc:
            return KeyReleaseResult(
                ok=False,
                key=b"",
                key_id="",
                source="remote_policy",
                errors=[f"KEY_BROKER_REQUEST_FAILED:{type(exc).__name__}"],
                metadata={},
            )
        if not isinstance(parsed, dict):
            return KeyReleaseResult(
                ok=False,
                key=b"",
                key_id="",
                source="remote_policy",
                errors=["KEY_BROKER_INVALID_RESPONSE"],
                metadata={},
            )
        if settings.TEE_KEY_BROKER_EXPECT_NONCE_ECHO:
            echoed = str(parsed.get("request_nonce", "")).strip()
            if not echoed or not hmac.compare_digest(echoed, request_nonce):
                return KeyReleaseResult(
                    ok=False,
                    key=b"",
                    key_id="",
                    source="remote_policy",
                    errors=["KEY_BROKER_NONCE_ECHO_MISMATCH"],
                    metadata=dict(parsed),
                )

        key_b64 = str(parsed.get("key_b64", "")).strip()
        key_id = str(parsed.get("key_id", "")).strip() or settings.TEE_SEAL_KEY_ID
        key, reason = self._decode_key(key_b64)
        if not key:
            return KeyReleaseResult(
                ok=False,
                key=b"",
                key_id=key_id,
                source="remote_policy",
                errors=[reason or "KEY_BROKER_INVALID_KEY"],
                metadata=dict(parsed if isinstance(parsed, dict) else {}),
            )
        return KeyReleaseResult(
            ok=True,
            key=key,
            key_id=key_id,
            source="remote_policy",
            errors=[],
            metadata=dict(parsed),
        )

    def release_key(self, *, attestation_context: Dict[str, Any], require_fresh: bool = False) -> KeyReleaseResult:
        with self._lock:
            if not require_fresh:
                cached = self._get_cached()
                if cached:
                    return cached

            provider = settings.TEE_KEY_RELEASE_PROVIDER
            if provider == "local_env":
                result = self._release_local_env()
            else:
                result = self._release_remote(attestation_context)

            if result.ok:
                self._cache_key(
                    key=result.key,
                    key_id=result.key_id,
                    source=result.source,
                    metadata=result.metadata,
                )
            return result


key_broker = PolicyBoundKeyBroker()

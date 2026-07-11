import base64
import json
import os
from typing import Any, Dict, Optional, Tuple

from app.shared.config import settings

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except Exception:  # pragma: no cover
    AESGCM = None


class AuditFieldCrypto:
    def __init__(self) -> None:
        self.enabled = bool(settings.AUDIT_FIELD_ENCRYPTION_ENABLED)
        self.key_id = settings.AUDIT_FIELD_ENCRYPTION_KEY_ID
        self._key: Optional[bytes] = None
        self._init_error: Optional[str] = None
        self._bootstrap()

    def _bootstrap(self) -> None:
        if not self.enabled:
            return
        if AESGCM is None:
            self._init_error = "cryptography package not installed"
            return
        raw = (settings.AUDIT_FIELD_ENCRYPTION_KEY_B64 or "").strip()
        if not raw:
            self._init_error = "AEGIS_AUDIT_FIELD_ENCRYPTION_KEY_B64 missing"
            return
        try:
            key = self._decode_base64url(raw)
            if len(key) != 32:
                self._init_error = "audit encryption key must decode to 32 bytes"
                return
            self._key = key
        except Exception as exc:
            self._init_error = f"invalid audit encryption key encoding ({type(exc).__name__})"

    @staticmethod
    def _decode_base64url(value: str) -> bytes:
        normalized = (value or "").strip()
        if not normalized:
            raise ValueError("empty base64 value")
        # Accept both padded and unpadded base64url input.
        padding = "=" * (-len(normalized) % 4)
        return base64.urlsafe_b64decode((normalized + padding).encode("utf-8"))

    def status(self) -> Dict[str, Any]:
        return {
            "enabled": self.enabled,
            "ready": bool(self.enabled and self._key),
            "key_id": self.key_id,
            "error": self._init_error or "",
        }

    def encrypt_value(self, value: Any) -> Tuple[bool, Any]:
        if not self.enabled:
            return False, value
        if not self._key or AESGCM is None:
            if settings.AUDIT_FIELD_ENCRYPTION_REQUIRE_KEY:
                raise RuntimeError(self._init_error or "audit encryption unavailable")
            return False, value
        plaintext = json.dumps(value, sort_keys=True, ensure_ascii=True).encode("utf-8")
        nonce = os.urandom(12)
        aad = self.key_id.encode("utf-8")
        aesgcm = AESGCM(self._key)
        ciphertext = aesgcm.encrypt(nonce, plaintext, aad)
        return True, {
            "__encrypted__": True,
            "alg": "AES-256-GCM",
            "v": 1,
            "key_id": self.key_id,
            "aad": self.key_id,
            "nonce_b64": base64.urlsafe_b64encode(nonce).decode("utf-8"),
            "ciphertext_b64": base64.urlsafe_b64encode(ciphertext).decode("utf-8"),
        }


audit_field_crypto = AuditFieldCrypto()

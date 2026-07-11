import base64
import hashlib
import json
import os
import time
from typing import Any, Dict, List, Tuple

from app.shared.config import settings

try:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, ed448, padding, rsa
except Exception:  # pragma: no cover
    hashes = serialization = ec = ed25519 = ed448 = padding = rsa = None


def _to_epoch(value: Any) -> int:
    if isinstance(value, (int, float)):
        return int(value)
    raw = str(value or "").strip()
    if not raw:
        return 0
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        import datetime

        dt = datetime.datetime.fromisoformat(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return int(dt.timestamp())
    except Exception:
        return 0


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1024 * 128)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _read_json(path: str) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    return data if isinstance(data, dict) else {}


def _verify_signature(public_key_pem: str, signature_b64: str, payload_bytes: bytes) -> Tuple[bool, str]:
    if not public_key_pem or not signature_b64:
        return False, "PROVENANCE_SIGNATURE_MISSING"
    if serialization is None:
        return False, "CRYPTOGRAPHY_UNAVAILABLE"
    try:
        pub = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
        sig = base64.urlsafe_b64decode(signature_b64.encode("utf-8"))
    except Exception:
        return False, "PROVENANCE_SIGNATURE_DECODE_ERROR"
    try:
        if isinstance(pub, rsa.RSAPublicKey):
            pub.verify(sig, payload_bytes, padding.PKCS1v15(), hashes.SHA256())
        elif isinstance(pub, ec.EllipticCurvePublicKey):
            pub.verify(sig, payload_bytes, ec.ECDSA(hashes.SHA256()))
        elif isinstance(pub, ed25519.Ed25519PublicKey):
            pub.verify(sig, payload_bytes)
        elif isinstance(pub, ed448.Ed448PublicKey):
            pub.verify(sig, payload_bytes)
        else:
            return False, "PROVENANCE_SIGNATURE_KEY_UNSUPPORTED"
    except Exception:
        return False, "PROVENANCE_SIGNATURE_INVALID"
    return True, ""


def verify_artifact_integrity() -> Dict[str, Any]:
    errors: List[str] = []
    warnings: List[str] = []

    binary_sha256 = ""
    if settings.TEE_BINARY_PATH:
        if not os.path.exists(settings.TEE_BINARY_PATH):
            errors.append("TEE_BINARY_NOT_FOUND")
        else:
            try:
                binary_sha256 = _sha256_file(settings.TEE_BINARY_PATH)
            except Exception:
                errors.append("TEE_BINARY_HASH_ERROR")
        allowed_binary_hashes = {
            item.strip().lower() for item in settings.TEE_BINARY_ALLOWED_SHA256 if item.strip()
        }
        if binary_sha256 and allowed_binary_hashes and binary_sha256.lower() not in allowed_binary_hashes:
            errors.append("TEE_BINARY_HASH_NOT_ALLOWLISTED")
    elif settings.TEE_ARTIFACT_VERIFICATION_REQUIRED:
        errors.append("TEE_BINARY_PATH_REQUIRED")

    sbom_sha256 = ""
    if settings.TEE_SBOM_PATH:
        if not os.path.exists(settings.TEE_SBOM_PATH):
            errors.append("TEE_SBOM_NOT_FOUND")
        else:
            try:
                sbom_sha256 = _sha256_file(settings.TEE_SBOM_PATH)
            except Exception:
                errors.append("TEE_SBOM_HASH_ERROR")
    elif settings.TEE_ARTIFACT_VERIFICATION_REQUIRED:
        errors.append("TEE_SBOM_PATH_REQUIRED")

    provenance_doc: Dict[str, Any] = {}
    provenance_payload = b""
    if settings.TEE_PROVENANCE_PATH:
        if not os.path.exists(settings.TEE_PROVENANCE_PATH):
            errors.append("TEE_PROVENANCE_NOT_FOUND")
        else:
            try:
                provenance_doc = _read_json(settings.TEE_PROVENANCE_PATH)
                provenance_payload = json.dumps(provenance_doc, sort_keys=True, ensure_ascii=True).encode("utf-8")
            except Exception:
                errors.append("TEE_PROVENANCE_PARSE_ERROR")
    elif settings.TEE_ARTIFACT_VERIFICATION_REQUIRED:
        errors.append("TEE_PROVENANCE_PATH_REQUIRED")

    image_digest = settings.TEE_IMAGE_DIGEST.strip().lower()
    allowed_image_digests = {
        item.strip().lower()
        for item in settings.TEE_IMAGE_ALLOWED_DIGESTS
        if item.strip()
    }
    if image_digest and allowed_image_digests and image_digest not in allowed_image_digests:
        errors.append("TEE_IMAGE_DIGEST_NOT_ALLOWLISTED")
    if settings.TEE_ARTIFACT_VERIFICATION_REQUIRED and not image_digest:
        errors.append("TEE_IMAGE_DIGEST_REQUIRED")

    if provenance_doc:
        materials = dict(provenance_doc.get("materials", {})) if isinstance(provenance_doc.get("materials", {}), dict) else {}
        signer = str(provenance_doc.get("signer", "")).strip().lower()
        allowed_signers = {s.strip().lower() for s in settings.TEE_PROVENANCE_ALLOWED_SIGNERS if s.strip()}
        if settings.TEE_PROVENANCE_REQUIRE_SIGNER and not signer:
            errors.append("TEE_PROVENANCE_SIGNER_MISSING")
        if allowed_signers and signer and signer not in allowed_signers:
            errors.append("TEE_PROVENANCE_SIGNER_NOT_ALLOWLISTED")

        issued_epoch = _to_epoch(provenance_doc.get("issued_at") or provenance_doc.get("timestamp"))
        if issued_epoch <= 0:
            errors.append("TEE_PROVENANCE_TIMESTAMP_INVALID")
        else:
            prov_age = int(time.time()) - issued_epoch
            if prov_age > max(60, int(settings.TEE_PROVENANCE_MAX_AGE_SECONDS)):
                errors.append("TEE_PROVENANCE_STALE")

        required_materials = [
            item.strip().lower()
            for item in settings.TEE_PROVENANCE_REQUIRED_MATERIALS
            if item.strip()
        ]
        if settings.TEE_PROVENANCE_REQUIRE_MATERIALS:
            for field in required_materials:
                if not str(provenance_doc.get(field, "")).strip() and not str(materials.get(field, "")).strip():
                    errors.append(f"TEE_PROVENANCE_MATERIAL_MISSING:{field}")

        expected_image = str(provenance_doc.get("image_digest") or materials.get("image_digest") or "").strip().lower()
        expected_sbom = str(provenance_doc.get("sbom_sha256") or materials.get("sbom_sha256") or "").strip().lower()
        expected_binary = str(provenance_doc.get("binary_sha256") or materials.get("binary_sha256") or "").strip().lower()
        if image_digest and expected_image and image_digest != expected_image:
            errors.append("TEE_PROVENANCE_IMAGE_MISMATCH")
        if sbom_sha256 and expected_sbom and sbom_sha256.lower() != expected_sbom:
            errors.append("TEE_PROVENANCE_SBOM_MISMATCH")
        if binary_sha256 and expected_binary and binary_sha256.lower() != expected_binary:
            errors.append("TEE_PROVENANCE_BINARY_MISMATCH")

    signature_key = settings.TEE_PROVENANCE_PUBLIC_KEY_PEM or str(provenance_doc.get("public_key_pem", "")).strip()
    signature_b64 = settings.TEE_PROVENANCE_SIGNATURE_B64 or str(provenance_doc.get("signature_b64", "")).strip()
    if signature_key and signature_b64:
        ok, reason = _verify_signature(
            signature_key,
            signature_b64,
            provenance_payload or json.dumps({}, sort_keys=True).encode("utf-8"),
        )
        if not ok:
            errors.append(reason)
    elif settings.TEE_ARTIFACT_VERIFICATION_REQUIRED:
        errors.append("TEE_PROVENANCE_SIGNATURE_NOT_CONFIGURED")

    return {
        "valid": not errors,
        "errors": errors,
        "warnings": warnings,
        "binary_sha256": binary_sha256,
        "sbom_sha256": sbom_sha256,
        "image_digest": image_digest,
    }


def verify_hardening_profile() -> Dict[str, Any]:
    errors: List[str] = []
    warnings: List[str] = []
    controls: Dict[str, Any] = {}
    checked_age_seconds = None

    if not settings.TEE_HARDENING_PROFILE_PATH:
        if settings.TEE_HARDENING_PROFILE_REQUIRED:
            errors.append("TEE_HARDENING_PROFILE_PATH_REQUIRED")
        return {
            "valid": not errors,
            "errors": errors,
            "warnings": warnings,
            "controls": controls,
            "checked_age_seconds": checked_age_seconds,
        }

    if not os.path.exists(settings.TEE_HARDENING_PROFILE_PATH):
        errors.append("TEE_HARDENING_PROFILE_NOT_FOUND")
        return {
            "valid": False,
            "errors": errors,
            "warnings": warnings,
            "controls": controls,
            "checked_age_seconds": checked_age_seconds,
        }

    try:
        profile = _read_json(settings.TEE_HARDENING_PROFILE_PATH)
    except Exception:
        return {
            "valid": False,
            "errors": ["TEE_HARDENING_PROFILE_PARSE_ERROR"],
            "warnings": warnings,
            "controls": controls,
            "checked_age_seconds": checked_age_seconds,
        }

    controls = dict(profile.get("controls", {})) if isinstance(profile.get("controls", {}), dict) else {}
    checked_epoch = _to_epoch(profile.get("checked_at") or profile.get("timestamp"))
    if checked_epoch <= 0:
        errors.append("TEE_HARDENING_CHECK_TIME_INVALID")
    else:
        checked_age_seconds = int(time.time()) - checked_epoch
        if checked_age_seconds > max(60, int(settings.TEE_HARDENING_MAX_AGE_SECONDS)):
            errors.append("TEE_HARDENING_PROFILE_STALE")

    if settings.TEE_HARDENING_REQUIRE_SIGNED_PROFILE:
        payload = dict(profile)
        payload.pop("signature_b64", None)
        key = settings.TEE_HARDENING_PROFILE_PUBLIC_KEY_PEM or str(profile.get("public_key_pem", "")).strip()
        signature = settings.TEE_HARDENING_PROFILE_SIGNATURE_B64 or str(profile.get("signature_b64", "")).strip()
        if not key or not signature:
            errors.append("TEE_HARDENING_SIGNATURE_NOT_CONFIGURED")
        else:
            ok, reason = _verify_signature(
                key,
                signature,
                json.dumps(payload, sort_keys=True, ensure_ascii=True).encode("utf-8"),
            )
            if not ok:
                errors.append(reason)

    required_controls = [c.strip() for c in settings.TEE_REQUIRED_HARDENING_CONTROLS if c.strip()]
    evidence_age_limit = max(60, int(settings.TEE_HARDENING_EVIDENCE_MAX_AGE_SECONDS))
    for name in required_controls:
        value = controls.get(name)
        if settings.TEE_HARDENING_REQUIRE_EVIDENCE:
            if not isinstance(value, dict):
                errors.append(f"TEE_HARDENING_EVIDENCE_MISSING:{name}")
                continue
            control_value = bool(value.get("value"))
            evidence = str(value.get("evidence", "")).strip()
            evidence_epoch = _to_epoch(value.get("checked_at") or value.get("timestamp"))
            if not control_value:
                errors.append(f"TEE_HARDENING_CONTROL_FAILED:{name}")
            if not evidence:
                errors.append(f"TEE_HARDENING_EVIDENCE_TEXT_MISSING:{name}")
            if evidence_epoch <= 0:
                errors.append(f"TEE_HARDENING_EVIDENCE_TIME_INVALID:{name}")
            elif int(time.time()) - evidence_epoch > evidence_age_limit:
                errors.append(f"TEE_HARDENING_EVIDENCE_STALE:{name}")
        else:
            if value is not True:
                errors.append(f"TEE_HARDENING_CONTROL_FAILED:{name}")

    return {
        "valid": not errors,
        "errors": errors,
        "warnings": warnings,
        "controls": controls,
        "checked_age_seconds": checked_age_seconds,
    }

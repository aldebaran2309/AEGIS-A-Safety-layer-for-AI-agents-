import base64
import datetime
import hashlib
import json
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from app.shared.config import settings
from app.shared.state_store import state_store

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, ed448, padding, rsa
except Exception:  # pragma: no cover
    x509 = hashes = ec = ed25519 = ed448 = padding = rsa = None


def _to_epoch(value: Any) -> Optional[int]:
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return int(value)
    raw = str(value).strip()
    if not raw:
        return None
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.datetime.fromisoformat(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return int(dt.timestamp())
    except Exception:
        return None


def _normalize_provider(name: str) -> str:
    raw = (name or "").strip().lower().replace("_", "-").replace(" ", "-")
    aliases = {
        "nitro": "nitro-enclaves",
        "aws-nitro": "nitro-enclaves",
        "sev-snp": "sev-snp",
        "amd-sev-snp": "sev-snp",
        "tdx": "tdx",
        "intel-tdx": "tdx",
        "azure-confidential": "azure-confidential",
        "gcp-confidential": "gcp-confidential",
        "nvidia-cc": "nvidia-cc",
        "nvidia-confidential-compute": "nvidia-cc",
        "simulated": "simulated",
    }
    return aliases.get(raw, raw or "simulated")


PROVIDER_MEASUREMENT_KEYS: Dict[str, List[str]] = {
    "nitro-enclaves": ["measurement", "pcr0", "image_sha256", "module_id"],
    "sev-snp": ["measurement", "report_measurement", "launch_digest", "vmpl_measurement"],
    "tdx": ["measurement", "mrtd", "mrsigner"],
    "azure-confidential": ["measurement", "x-ms-sevsnpvm-hostdata", "host_data"],
    "gcp-confidential": ["measurement", "instance_measurement"],
    "nvidia-cc": ["measurement", "gpu_measurement"],
    "simulated": ["measurement", "digest"],
}

PROVIDER_NONCE_KEYS: Dict[str, List[str]] = {
    "nitro-enclaves": ["nonce", "challenge_nonce", "report_nonce"],
    "sev-snp": ["nonce", "report_data", "challenge_nonce"],
    "tdx": ["nonce", "report_data", "challenge_nonce"],
    "azure-confidential": ["nonce", "challenge_nonce", "report_data"],
    "gcp-confidential": ["nonce", "challenge_nonce"],
    "nvidia-cc": ["nonce", "challenge_nonce"],
    "simulated": ["nonce"],
}

PROVIDER_ISSUED_AT_KEYS: Dict[str, List[str]] = {
    "nitro-enclaves": ["issued_at", "timestamp", "iat"],
    "sev-snp": ["issued_at", "timestamp", "iat"],
    "tdx": ["issued_at", "timestamp", "iat"],
    "azure-confidential": ["issued_at", "timestamp", "iat"],
    "gcp-confidential": ["issued_at", "timestamp", "iat"],
    "nvidia-cc": ["issued_at", "timestamp", "iat"],
    "simulated": ["issued_at", "timestamp", "iat"],
}

PROVIDER_REQUIRED_CLAIMS: Dict[str, List[str]] = {
    "nitro-enclaves": ["measurement", "nonce", "issued_at", "pcr0"],
    "sev-snp": ["measurement", "nonce", "issued_at", "boot_chain", "app_binary"],
    "tdx": ["measurement", "nonce", "issued_at", "mrtd", "mrsigner"],
    "azure-confidential": ["measurement", "nonce", "issued_at", "boot_chain"],
    "gcp-confidential": ["measurement", "nonce", "issued_at", "boot_chain"],
    "nvidia-cc": ["measurement", "nonce", "issued_at", "gpu_firmware", "cc_mode"],
    "simulated": ["measurement", "nonce", "issued_at"],
}


@dataclass
class AttestationVerificationResult:
    valid: bool
    provider: str
    measurement: str
    nonce: str
    signer: str
    issued_at_epoch: Optional[int]
    attestation_sha256: str
    errors: List[str]
    warnings: List[str]
    claims: Dict[str, Any]


def _extract_first(doc: Dict[str, Any], keys: List[str]) -> str:
    for key in keys:
        val = doc.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


def _claim_present(claims: Dict[str, Any], path: str) -> bool:
    parts = [p for p in str(path or "").split(".") if p]
    if not parts:
        return False
    cur: Any = claims
    for part in parts:
        if not isinstance(cur, dict) or part not in cur:
            return False
        cur = cur.get(part)
    if isinstance(cur, str):
        return bool(cur.strip())
    if isinstance(cur, list):
        return len(cur) > 0
    return cur is not None


def _find_measurement(provider: str, doc: Dict[str, Any], claims: Dict[str, Any]) -> str:
    keys = PROVIDER_MEASUREMENT_KEYS.get(provider, ["measurement"])
    val = _extract_first(claims, keys)
    if val:
        return val
    return _extract_first(doc, keys)


def _find_nonce(provider: str, doc: Dict[str, Any], claims: Dict[str, Any]) -> str:
    keys = PROVIDER_NONCE_KEYS.get(provider, ["nonce"])
    val = _extract_first(claims, keys)
    if val:
        return val
    return _extract_first(doc, keys)


def _find_issued_at(provider: str, doc: Dict[str, Any], claims: Dict[str, Any]) -> Optional[int]:
    keys = PROVIDER_ISSUED_AT_KEYS.get(provider, ["issued_at", "timestamp", "iat"])
    for key in keys:
        if key in claims:
            epoch = _to_epoch(claims.get(key))
            if epoch is not None:
                return epoch
    for key in keys:
        if key in doc:
            epoch = _to_epoch(doc.get(key))
            if epoch is not None:
                return epoch
    return None


def _cert_fingerprint_sha256_hex(cert: Any) -> str:
    digest = cert.fingerprint(hashes.SHA256())
    return digest.hex().lower()


def _verify_cert_signature(cert: Any, issuer: Any) -> bool:
    pub = issuer.public_key()
    try:
        if isinstance(pub, rsa.RSAPublicKey):
            pub.verify(
                cert.signature,
                cert.tbs_certificate_bytes,
                padding.PKCS1v15(),
                cert.signature_hash_algorithm,
            )
            return True
        if isinstance(pub, ec.EllipticCurvePublicKey):
            pub.verify(
                cert.signature,
                cert.tbs_certificate_bytes,
                ec.ECDSA(cert.signature_hash_algorithm),
            )
            return True
        if isinstance(pub, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
            pub.verify(cert.signature, cert.tbs_certificate_bytes)
            return True
    except Exception:
        return False
    return False


def _verify_cert_chain(chain_pem: List[str], errors: List[str]) -> Tuple[Optional[Any], str]:
    if x509 is None:
        errors.append("ATTESTATION_CRYPTOGRAPHY_UNAVAILABLE")
        return None, ""
    if not chain_pem:
        errors.append("ATTESTATION_CERT_CHAIN_MISSING")
        return None, ""

    certs = []
    for pem in chain_pem:
        try:
            certs.append(x509.load_pem_x509_certificate(pem.encode("utf-8")))
        except Exception:
            errors.append("ATTESTATION_CERT_PARSE_ERROR")
            return None, ""

    now = datetime.datetime.now(tz=datetime.timezone.utc)
    for cert in certs:
        try:
            if cert.not_valid_before_utc > now or cert.not_valid_after_utc < now:
                errors.append("ATTESTATION_CERT_EXPIRED_OR_NOT_YET_VALID")
                return None, ""
        except Exception:
            errors.append("ATTESTATION_CERT_VALIDITY_CHECK_FAILED")
            return None, ""

    for idx in range(0, len(certs) - 1):
        if not _verify_cert_signature(certs[idx], certs[idx + 1]):
            errors.append("ATTESTATION_CERT_CHAIN_INVALID")
            return None, ""

    if settings.TEE_REQUIRE_CERT_CHAIN_CA:
        # Issuers in the chain (intermediates + root) must be CA certs.
        for idx in range(1, len(certs)):
            cert = certs[idx]
            try:
                bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
                if not bool(getattr(bc, "ca", False)):
                    errors.append("ATTESTATION_CERT_ISSUER_NOT_CA")
                    return None, ""
            except Exception:
                errors.append("ATTESTATION_CERT_BASIC_CONSTRAINTS_MISSING")
                return None, ""

    if settings.TEE_REQUIRE_SELF_SIGNED_ROOT:
        root = certs[-1]
        # Root must be self-issued and self-signed.
        if root.issuer != root.subject or not _verify_cert_signature(root, root):
            errors.append("ATTESTATION_ROOT_NOT_SELF_SIGNED")
            return None, ""

    revoked_fps = {v.strip().lower() for v in settings.TEE_REVOKED_CERT_SHA256 if v.strip()}
    revoked_serials = {v.strip().lower().replace("0x", "") for v in settings.TEE_REVOKED_CERT_SERIALS if v.strip()}
    for cert in certs:
        fp = _cert_fingerprint_sha256_hex(cert)
        serial_hex = format(int(cert.serial_number), "x").lower()
        if fp in revoked_fps or serial_hex in revoked_serials:
            errors.append("ATTESTATION_CERT_REVOKED")
            return None, ""

    root_fp = _cert_fingerprint_sha256_hex(certs[-1])
    allowed_roots = {v.strip().lower() for v in settings.TEE_TRUSTED_ROOT_CERT_SHA256 if v.strip()}
    if allowed_roots and root_fp not in allowed_roots:
        errors.append("ATTESTATION_ROOT_NOT_ALLOWLISTED")
        return None, root_fp
    return certs[0].public_key(), root_fp


def _verify_provider_evidence(provider: str, claims: Dict[str, Any], errors: List[str]) -> None:
    if not settings.TEE_PROVIDER_EVIDENCE_STRICT:
        return
    required = list(PROVIDER_REQUIRED_CLAIMS.get(provider, ["measurement", "nonce", "issued_at"]))
    required.extend(settings.TEE_PROVIDER_EXTRA_REQUIRED_CLAIMS)
    missing = [path for path in required if not _claim_present(claims, path)]
    if missing:
        errors.append("ATTESTATION_PROVIDER_EVIDENCE_MISSING:" + ",".join(sorted(set(missing))[:12]))


def _verify_ocsp_staple(doc: Dict[str, Any], errors: List[str], warnings: List[str]) -> None:
    if not settings.TEE_REQUIRE_OCSP_STAPLE:
        return
    ocsp = doc.get("ocsp", {})
    if not isinstance(ocsp, dict):
        errors.append("ATTESTATION_OCSP_MISSING")
        return
    status = str(ocsp.get("status", "")).strip().lower()
    if status != "good":
        errors.append("ATTESTATION_OCSP_NOT_GOOD")
        return
    this_update = _to_epoch(ocsp.get("this_update") or ocsp.get("updated_at") or ocsp.get("timestamp"))
    if this_update is None:
        errors.append("ATTESTATION_OCSP_TIMESTAMP_INVALID")
        return
    age = int(time.time()) - int(this_update)
    max_age = max(60, int(settings.TEE_OCSP_MAX_AGE_SECONDS))
    if age > max_age:
        errors.append("ATTESTATION_OCSP_STALE")
    elif age > max_age // 2:
        warnings.append("ATTESTATION_OCSP_AGE_WARNING")


def _verify_attestation_signature(
    *,
    public_key: Any,
    signature_b64: str,
    claims: Dict[str, Any],
    errors: List[str],
) -> None:
    if not signature_b64:
        errors.append("ATTESTATION_SIGNATURE_MISSING")
        return
    if public_key is None:
        errors.append("ATTESTATION_SIGNATURE_KEY_MISSING")
        return
    try:
        signature = base64.urlsafe_b64decode(signature_b64.encode("utf-8"))
    except Exception:
        errors.append("ATTESTATION_SIGNATURE_DECODE_ERROR")
        return

    payload = json.dumps(claims or {}, sort_keys=True, ensure_ascii=True).encode("utf-8")
    try:
        if isinstance(public_key, rsa.RSAPublicKey):
            public_key.verify(signature, payload, padding.PKCS1v15(), hashes.SHA256())
        elif isinstance(public_key, ec.EllipticCurvePublicKey):
            public_key.verify(signature, payload, ec.ECDSA(hashes.SHA256()))
        elif isinstance(public_key, ed25519.Ed25519PublicKey):
            public_key.verify(signature, payload)
        elif isinstance(public_key, ed448.Ed448PublicKey):
            public_key.verify(signature, payload)
        else:
            errors.append("ATTESTATION_SIGNATURE_KEY_UNSUPPORTED")
            return
    except Exception:
        errors.append("ATTESTATION_SIGNATURE_INVALID")


def verify_attestation_document(raw_doc: Dict[str, Any]) -> AttestationVerificationResult:
    errors: List[str] = []
    warnings: List[str] = []
    doc = dict(raw_doc or {})
    claims = dict(doc.get("claims", {})) if isinstance(doc.get("claims", {}), dict) else {}

    provider = _normalize_provider(str(doc.get("provider", "")).strip() or settings.TEE_PROVIDER)
    measurement = _find_measurement(provider, doc, claims)
    nonce = _find_nonce(provider, doc, claims)
    issued_at_epoch = _find_issued_at(provider, doc, claims)
    signer = str(doc.get("signer", "")).strip() or str(claims.get("signer", "")).strip()
    attestation_sha256 = hashlib.sha256(
        json.dumps(doc, sort_keys=True, ensure_ascii=True).encode("utf-8")
    ).hexdigest()

    if not measurement:
        errors.append("ATTESTATION_MEASUREMENT_MISSING")
    if settings.TEE_NONCE_REQUIRED:
        if not nonce:
            errors.append("ATTESTATION_NONCE_MISSING")
        elif len(nonce) < 16:
            errors.append("ATTESTATION_NONCE_TOO_SHORT")
    if issued_at_epoch is None:
        errors.append("ATTESTATION_ISSUED_AT_INVALID")
    else:
        age = int(time.time()) - int(issued_at_epoch)
        max_age = max(30, int(settings.TEE_ATTESTATION_MAX_AGE_SECONDS))
        max_future_skew = max(0, int(settings.TEE_ATTESTATION_MAX_FUTURE_SKEW_SECONDS))
        if age < -max_future_skew:
            errors.append("ATTESTATION_ISSUED_AT_IN_FUTURE")
        elif age > max_age:
            errors.append("ATTESTATION_STALE")
        elif age > max_age // 2:
            warnings.append("ATTESTATION_AGE_WARNING")

    _verify_provider_evidence(provider, claims, errors)
    _verify_ocsp_staple(doc, errors, warnings)

    expected_measurements = {v.strip().lower() for v in settings.TEE_EXPECTED_MEASUREMENTS if v.strip()}
    if expected_measurements and measurement and measurement.lower() not in expected_measurements:
        errors.append("ATTESTATION_MEASUREMENT_NOT_ALLOWLISTED")

    expected_signers = {v.strip().lower() for v in settings.TEE_EXPECTED_SIGNERS if v.strip()}
    if expected_signers and signer and signer.lower() not in expected_signers:
        errors.append("ATTESTATION_SIGNER_NOT_ALLOWLISTED")
    revoked_signers = {v.strip().lower() for v in settings.TEE_REVOKED_SIGNERS if v.strip()}
    if signer and signer.lower() in revoked_signers:
        errors.append("ATTESTATION_SIGNER_REVOKED")

    chain_raw = doc.get("cert_chain_pem", [])
    chain_pem: List[str] = []
    if isinstance(chain_raw, str) and chain_raw.strip():
        chain_pem = [chain_raw]
    elif isinstance(chain_raw, list):
        chain_pem = [str(item) for item in chain_raw if str(item).strip()]

    public_key = None
    signed_required = provider != "simulated" or settings.TEE_REQUIRE_SIGNED_ATTESTATION
    if signed_required:
        public_key, _ = _verify_cert_chain(chain_pem, errors)
        _verify_attestation_signature(
            public_key=public_key,
            signature_b64=str(doc.get("signature_b64", "")).strip(),
            claims=claims,
            errors=errors,
        )
        if settings.TEE_REQUIRE_SIGNED_CLAIM_BINDING:
            signed_measurement = _find_measurement(provider, {}, claims)
            signed_nonce = _find_nonce(provider, {}, claims)
            signed_issued_at = _find_issued_at(provider, {}, claims)
            if not signed_measurement:
                errors.append("ATTESTATION_SIGNED_MEASUREMENT_MISSING")
            if settings.TEE_NONCE_REQUIRED and not signed_nonce:
                errors.append("ATTESTATION_SIGNED_NONCE_MISSING")
            if signed_issued_at is None:
                errors.append("ATTESTATION_SIGNED_ISSUED_AT_MISSING")

    if settings.TEE_NONCE_ONE_TIME and nonce:
        nonce_digest = hashlib.sha256(nonce.encode("utf-8")).hexdigest()
        if state_store.tee_nonce_used(nonce_digest):
            errors.append("ATTESTATION_NONCE_REPLAY_DETECTED")
        elif not errors:
            # Mark only after full successful verification path.
            marked = state_store.mark_tee_nonce_used(
                nonce_digest=nonce_digest,
                provider=provider,
                measurement=measurement,
            )
            if not marked:
                errors.append("ATTESTATION_NONCE_REPLAY_DETECTED")

    valid = not errors
    state_store.append_tee_attestation_event(
        provider=provider,
        measurement=measurement or "",
        attestation_sha256=attestation_sha256,
        verified=valid,
        reason=";".join(errors) if errors else "VERIFIED",
    )

    return AttestationVerificationResult(
        valid=valid,
        provider=provider,
        measurement=measurement,
        nonce=nonce,
        signer=signer,
        issued_at_epoch=issued_at_epoch,
        attestation_sha256=attestation_sha256,
        errors=errors,
        warnings=warnings,
        claims=claims,
    )

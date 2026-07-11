import base64
import datetime
import hashlib
import json
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from app.shared.attestation import AttestationVerificationResult, verify_attestation_document
from app.shared.attestation_chain import verify_attestation_chain
from app.shared.attestation_bundle import resolve_cpu_attestation_source
from app.shared.config import settings
from app.shared.key_release import key_broker
from app.shared.provenance import verify_artifact_integrity, verify_hardening_profile
from app.shared.state_store import state_store

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except Exception:  # pragma: no cover
    AESGCM = None


@dataclass
class TeeGateResult:
    decision: str
    reason_codes: List[str]
    summary: Dict[str, Any]


class TrustedExecutionRuntime:
    """
    Trusted execution controller for confidential AEGIS operations.
    Implements:
    - provider attestation verification with nonce freshness + replay checks
    - production fail-closed checks
    - KMS/HSM policy-bound key release for payload sealing
    - artifact provenance and hardening profile validation
    - measurement drift detection against durable baseline
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._last_refresh_epoch = 0
        self._attestation_doc: Dict[str, Any] = {}
        self._attestation: Optional[AttestationVerificationResult] = None
        self._artifact_status: Dict[str, Any] = {"valid": False, "errors": ["NOT_CHECKED"], "warnings": []}
        self._hardening_status: Dict[str, Any] = {"valid": False, "errors": ["NOT_CHECKED"], "warnings": []}
        self._drift_error = ""
        self._drift_warning = ""
        self._active_challenges: Dict[str, int] = {}
        self._refresh_runtime_state(force=True)

    @property
    def enforced(self) -> bool:
        return bool(settings.TEE_ENFORCED)

    def _read_attestation_doc(self) -> Dict[str, Any]:
        raw = resolve_cpu_attestation_source(settings.TEE_ATTESTATION_DOC)
        if not raw:
            return {}
        try:
            import os

            if os.path.exists(raw):
                with open(raw, "r", encoding="utf-8") as f:
                    doc = json.load(f)
            else:
                doc = json.loads(raw)
        except Exception:
            return {}
        return dict(doc) if isinstance(doc, dict) else {}

    def _cleanup_challenges(self) -> None:
        now = int(time.time())
        expired = [nonce for nonce, exp in self._active_challenges.items() if exp <= now]
        for nonce in expired:
            self._active_challenges.pop(nonce, None)
        max_active = max(8, int(settings.TEE_CHALLENGE_MAX_ACTIVE))
        if len(self._active_challenges) > max_active:
            for nonce in sorted(self._active_challenges, key=self._active_challenges.get)[:-max_active]:
                self._active_challenges.pop(nonce, None)

    def issue_nonce_challenge(self, ttl_seconds: Optional[int] = None) -> Dict[str, Any]:
        with self._lock:
            self._cleanup_challenges()
            ttl = max(30, int(ttl_seconds or settings.TEE_CHALLENGE_TTL_SECONDS))
            nonce = secrets.token_urlsafe(24)
            expires_at = int(time.time()) + ttl
            self._active_challenges[nonce] = expires_at
            return {"nonce": nonce, "expires_at_epoch": expires_at, "ttl_seconds": ttl}

    def _validate_nonce_binding(self, nonce: str) -> List[str]:
        if not settings.TEE_CHALLENGE_REQUIRED:
            return []
        self._cleanup_challenges()
        if not nonce:
            return ["ATTESTATION_NONCE_REQUIRED_BY_CHALLENGE_POLICY"]
        exp = self._active_challenges.get(nonce)
        if exp is None:
            return ["ATTESTATION_NONCE_NOT_ISSUED_OR_ALREADY_USED"]
        if exp <= int(time.time()):
            self._active_challenges.pop(nonce, None)
            return ["ATTESTATION_NONCE_CHALLENGE_EXPIRED"]
        # Consume challenge once used.
        self._active_challenges.pop(nonce, None)
        return []

    def _refresh_runtime_state(self, force: bool = False) -> None:
        with self._lock:
            now = int(time.time())
            min_interval = max(3, int(settings.TEE_RUNTIME_REVALIDATE_SECONDS))
            if not force and now - self._last_refresh_epoch < min_interval:
                return
            self._last_refresh_epoch = now

            self._drift_error = ""
            self._drift_warning = ""
            self._attestation_doc = self._read_attestation_doc()
            self._attestation = verify_attestation_document(self._attestation_doc) if self._attestation_doc else None
            self._artifact_status = verify_artifact_integrity()
            self._hardening_status = verify_hardening_profile()

            if not self._attestation:
                return

            # Optional nonce challenge binding.
            nonce_errors = self._validate_nonce_binding(self._attestation.nonce)
            if nonce_errors:
                self._attestation.errors.extend(nonce_errors)
                self._attestation.valid = False

            # Continuous drift detection against durable baseline.
            if settings.TEE_DRIFT_DETECTION_ENABLED and self._attestation.measurement:
                baseline = state_store.get_tee_measurement_baseline(self._attestation.provider)
                if not baseline:
                    state_store.upsert_tee_measurement_baseline(
                        provider=self._attestation.provider,
                        measurement=self._attestation.measurement,
                        attestation_sha256=self._attestation.attestation_sha256,
                        signer=self._attestation.signer,
                    )
                else:
                    baseline_measurement = str(baseline.get("measurement", "")).strip()
                    if baseline_measurement and baseline_measurement != self._attestation.measurement:
                        if settings.TEE_ALLOW_MEASUREMENT_ROTATION:
                            self._drift_warning = "TEE_MEASUREMENT_CHANGED_ROTATION_ALLOWED"
                            state_store.upsert_tee_measurement_baseline(
                                provider=self._attestation.provider,
                                measurement=self._attestation.measurement,
                                attestation_sha256=self._attestation.attestation_sha256,
                                signer=self._attestation.signer,
                            )
                        else:
                            self._drift_error = "TEE_MEASUREMENT_DRIFT_DETECTED"
                            if settings.TEE_FAIL_ON_MEASUREMENT_DRIFT:
                                self._attestation.errors.append(self._drift_error)
                                self._attestation.valid = False

    def attestation_valid(self) -> bool:
        self._refresh_runtime_state(force=False)
        if not settings.TEE_ATTESTATION_REQUIRED:
            return True
        return bool(self._attestation and self._attestation.valid and not self._attestation.errors)

    def _execution_attestation_freshness(self) -> Dict[str, Any]:
        self._refresh_runtime_state(force=False)
        if not settings.TEE_EXECUTION_REQUIRE_FRESH_ATTESTATION:
            return {
                "required": False,
                "fresh": True,
                "age_seconds": None,
                "max_age_seconds": int(settings.TEE_EXECUTION_MAX_ATTESTATION_AGE_SECONDS),
                "reason": "",
            }
        if not self._attestation or self._attestation.issued_at_epoch is None:
            return {
                "required": True,
                "fresh": False,
                "age_seconds": None,
                "max_age_seconds": int(settings.TEE_EXECUTION_MAX_ATTESTATION_AGE_SECONDS),
                "reason": "ATTESTATION_ISSUED_AT_MISSING",
            }
        now = int(time.time())
        age = now - int(self._attestation.issued_at_epoch)
        max_age = max(15, int(settings.TEE_EXECUTION_MAX_ATTESTATION_AGE_SECONDS))
        if age < 0:
            return {
                "required": True,
                "fresh": False,
                "age_seconds": age,
                "max_age_seconds": max_age,
                "reason": "ATTESTATION_ISSUED_AT_IN_FUTURE",
            }
        if age > max_age:
            return {
                "required": True,
                "fresh": False,
                "age_seconds": age,
                "max_age_seconds": max_age,
                "reason": "ATTESTATION_TOO_OLD_FOR_EXECUTION",
            }
        return {
            "required": True,
            "fresh": True,
            "age_seconds": age,
            "max_age_seconds": max_age,
            "reason": "",
        }

    def execution_attestation_ready(self) -> bool:
        info = self._execution_attestation_freshness()
        return bool(info.get("fresh", False))

    def _attestation_context(self) -> Dict[str, Any]:
        att = self._attestation
        if not att:
            return {
                "provider": settings.TEE_PROVIDER,
                "measurement": "",
                "attestation_sha256": "",
                "nonce": "",
                "signer": "",
            }
        return {
            "provider": att.provider,
            "measurement": att.measurement,
            "attestation_sha256": att.attestation_sha256,
            "nonce": att.nonce,
            "signer": att.signer,
        }

    def sealing_ready(self) -> bool:
        self._refresh_runtime_state(force=False)
        if not settings.TEE_SEAL_PAYLOADS:
            return True
        if AESGCM is None:
            return False
        if settings.TEE_KEY_RELEASE_REQUIRE_ATTESTATION and not self.attestation_valid():
            return False
        result = key_broker.release_key(attestation_context=self._attestation_context(), require_fresh=False)
        return bool(result.ok and len(result.key) == 32)

    def health(self) -> Dict[str, Any]:
        self._refresh_runtime_state(force=False)
        execution_freshness = self._execution_attestation_freshness()
        attestation_sha = self._attestation.attestation_sha256 if self._attestation else ""
        key_preview = key_broker.release_key(attestation_context=self._attestation_context(), require_fresh=False)
        key_release_ok = bool(key_preview.ok)
        key_release_errors = list(key_preview.errors)
        key_release_source = key_preview.source
        if not settings.TEE_SEAL_PAYLOADS:
            key_release_ok = True
            key_release_errors = []
            key_release_source = "not-required"
        return {
            "enforced": bool(settings.TEE_ENFORCED),
            "enforce_non_prod": bool(settings.TEE_ENFORCE_NON_PROD),
            "fail_closed": bool(settings.TEE_FAIL_CLOSED),
            "provider": settings.TEE_PROVIDER,
            "interface_id": settings.TEE_INTERFACE_ID,
            "attestation_required": bool(settings.TEE_ATTESTATION_REQUIRED),
            "attestation_present": bool(self._attestation_doc),
            "attestation_valid": self.attestation_valid(),
            "attestation_sha256": attestation_sha,
            "attestation_errors": list(self._attestation.errors) if self._attestation else ["ATTESTATION_MISSING"],
            "attestation_warnings": list(self._attestation.warnings) if self._attestation else [],
            "attestation_provider": self._attestation.provider if self._attestation else settings.TEE_PROVIDER,
            "measurement": self._attestation.measurement if self._attestation else "",
            "nonce_seen": bool((self._attestation.nonce if self._attestation else "")),
            "execution_attestation_fresh_required": bool(settings.TEE_EXECUTION_REQUIRE_FRESH_ATTESTATION),
            "execution_attestation_fresh": bool(execution_freshness.get("fresh", False)),
            "execution_attestation_age_seconds": execution_freshness.get("age_seconds"),
            "execution_attestation_max_age_seconds": execution_freshness.get("max_age_seconds"),
            "execution_attestation_reason": execution_freshness.get("reason", ""),
            "provider_evidence_strict": bool(settings.TEE_PROVIDER_EVIDENCE_STRICT),
            "ocsp_required": bool(settings.TEE_REQUIRE_OCSP_STAPLE),
            "drift_error": self._drift_error,
            "drift_warning": self._drift_warning,
            "seal_payloads": bool(settings.TEE_SEAL_PAYLOADS),
            "seal_key_id": settings.TEE_SEAL_KEY_ID,
            "seal_ready": self.sealing_ready(),
            "key_release_provider": settings.TEE_KEY_RELEASE_PROVIDER,
            "key_broker_mtls_enabled": bool(settings.TEE_KEY_BROKER_MTLS_ENABLED),
            "key_broker_token_required": bool(settings.TEE_KEY_BROKER_REQUIRE_TOKEN),
            "key_release_ok": key_release_ok,
            "key_release_source": key_release_source,
            "key_release_errors": key_release_errors,
            "local_only_inference": not settings.TEE_ALLOW_EXTERNAL_LLM,
            "allow_live_connectors": bool(settings.TEE_ALLOW_LIVE_CONNECTORS),
            "connector_mode": settings.CONNECTOR_MODE,
            "live_execution_enabled": settings.ENABLE_LIVE_EXECUTION,
            "rag_provider": settings.RAG_PROVIDER,
            "software_attestation_required": bool(settings.TEE_SOFTWARE_ATTESTATION_REQUIRED),
            "artifact_integrity": self._artifact_status,
            "provenance_signer_required": bool(settings.TEE_PROVENANCE_REQUIRE_SIGNER),
            "hardening_profile": self._hardening_status,
            "hardening_evidence_required": bool(settings.TEE_HARDENING_REQUIRE_EVIDENCE),
            "challenge_required": settings.TEE_CHALLENGE_REQUIRED,
            "active_challenges": len(self._active_challenges),
        }

    def startup_assertions(self) -> None:
        self._refresh_runtime_state(force=True)
        if not settings.TEE_ENFORCED:
            return

        health = self.health()
        blockers: List[str] = []
        if settings.TEE_ATTESTATION_REQUIRED and not self.attestation_valid():
            details = ",".join(health.get("attestation_errors", [])[:4]) or "UNKNOWN_ATTESTATION_ERROR"
            blockers.append(f"TEE attestation validation failed ({details})")
        if (
            settings.TEE_EXECUTION_REQUIRE_FRESH_ATTESTATION
            and not self.execution_attestation_ready()
        ):
            fresh_reason = health.get("execution_attestation_reason", "ATTESTATION_TOO_OLD_FOR_EXECUTION")
            blockers.append(f"TEE execution freshness check failed ({fresh_reason})")
        if settings.TEE_ARTIFACT_VERIFICATION_REQUIRED and not bool(self._artifact_status.get("valid", False)):
            blockers.append(
                "TEE artifact verification failed: "
                + ",".join(self._artifact_status.get("errors", []))
            )
        if settings.TEE_HARDENING_PROFILE_REQUIRED and not bool(self._hardening_status.get("valid", False)):
            blockers.append(
                "TEE hardening profile check failed: "
                + ",".join(self._hardening_status.get("errors", []))
            )
        if settings.TEE_KEY_RELEASE_PROVIDER == "local_env" and settings.IS_PRODUCTION:
            blockers.append("local_env key provider is forbidden in production TEE mode")
        if settings.TEE_SEAL_PAYLOADS and settings.TEE_SEAL_REQUIRE_KEY and not self.sealing_ready():
            if settings.TEE_KEY_RELEASE_REQUIRE_ATTESTATION and not self.attestation_valid():
                blockers.append(
                    "TEE payload sealing key is not ready (attestation invalid blocks key release)"
                )
            else:
                key_errors = ",".join(health.get("key_release_errors", [])[:3]) or "KEY_RELEASE_UNAVAILABLE"
                blockers.append(f"TEE payload sealing key is not ready ({key_errors})")
        if settings.TEE_KEY_RELEASE_REQUIRE_ATTESTATION and not self.attestation_valid():
            blockers.append("KMS/HSM key release requires valid attestation")
        if not settings.TEE_ALLOW_EXTERNAL_LLM and settings.RAG_PROVIDER not in ("local", "local_tee"):
            blockers.append("TEE enforced mode requires local-only diagnosis provider")
        if (
            settings.CONNECTOR_MODE == "live"
            and settings.ENABLE_LIVE_EXECUTION
            and not settings.TEE_ALLOW_LIVE_CONNECTORS
        ):
            blockers.append("TEE enforced mode blocks live cloud connector execution by policy")
        if self._drift_error and settings.TEE_FAIL_ON_MEASUREMENT_DRIFT:
            blockers.append(self._drift_error)
        chain = verify_attestation_chain(self._attestation_doc if self._attestation_doc else None)
        if settings.TEE_REQUIRE_REFERENCE_MEASUREMENTS and not chain.get("reference_configured", False):
            blockers.append("TEE reference registry is required but not configured")
        if (
            settings.TEE_REQUIRE_REFERENCE_MEASUREMENTS
            and settings.TEE_FAIL_ON_STALE_REFERENCE
            and not chain.get("reference_fresh", False)
        ):
            blockers.append("TEE reference registry is stale")
        if blockers and settings.TEE_FAIL_CLOSED:
            raise RuntimeError("Fail-closed startup: " + "; ".join(blockers))

    def evaluate_gate(self, *, environment: str, metadata: Optional[Dict[str, Any]] = None) -> TeeGateResult:
        self._refresh_runtime_state(force=False)
        env_norm = (environment or "").strip().lower()
        should_enforce = settings.TEE_ENFORCED and (
            env_norm == "production" or settings.TEE_ENFORCE_NON_PROD
        )
        summary = {
            "enforced": bool(settings.TEE_ENFORCED),
            "provider": settings.TEE_PROVIDER,
            "interface_id": settings.TEE_INTERFACE_ID,
            "attestation_valid": self.attestation_valid(),
            "execution_attestation_fresh": self.execution_attestation_ready(),
            "seal_ready": self.sealing_ready(),
            "environment": env_norm,
            "tenant_id": str((metadata or {}).get("tenant_id", "")),
            "measurement": self._attestation.measurement if self._attestation else "",
            "attestation_sha256": self._attestation.attestation_sha256 if self._attestation else "",
            "drift_error": self._drift_error,
        }
        if not should_enforce:
            return TeeGateResult(decision="PERMIT", reason_codes=[], summary=summary)

        reasons: List[str] = []
        if settings.TEE_ATTESTATION_REQUIRED and not self.attestation_valid():
            reasons.append(
                "TEE_ATTESTATION_INVALID: Trusted execution attestation is required and not valid."
            )
        if (
            settings.TEE_EXECUTION_REQUIRE_FRESH_ATTESTATION
            and not self.execution_attestation_ready()
        ):
            reasons.append(
                "TEE_ATTESTATION_STALE: Execution requires fresh attestation evidence."
            )
        if settings.TEE_ARTIFACT_VERIFICATION_REQUIRED and not bool(self._artifact_status.get("valid", False)):
            reasons.append(
                "TEE_ARTIFACT_INTEGRITY_FAILED: Runtime artifact signature/SBOM/provenance checks failed."
            )
        if settings.TEE_HARDENING_PROFILE_REQUIRED and not bool(self._hardening_status.get("valid", False)):
            reasons.append(
                "TEE_HARDENING_PROFILE_FAILED: Side-channel hardening controls are not compliant."
            )
        if self._drift_error and settings.TEE_FAIL_ON_MEASUREMENT_DRIFT:
            reasons.append(
                "TEE_MEASUREMENT_DRIFT_DENY: Attestation measurement drift detected."
            )
        if settings.TEE_SEAL_PAYLOADS and settings.TEE_SEAL_REQUIRE_KEY and not self.sealing_ready():
            reasons.append(
                "TEE_SEALING_NOT_READY: Payload sealing key release failed policy checks."
            )
        if settings.TEE_KEY_RELEASE_REQUIRE_ATTESTATION and not self.attestation_valid():
            reasons.append(
                "TEE_KEY_RELEASE_POLICY_DENY: key release requires valid attestation context."
            )
        if not settings.TEE_ALLOW_EXTERNAL_LLM and settings.RAG_PROVIDER not in ("local", "local_tee"):
            reasons.append(
                "TEE_EXTERNAL_LLM_BLOCKED: TEE mode forbids external LLM providers for confidential data."
            )
        if (
            settings.CONNECTOR_MODE == "live"
            and settings.ENABLE_LIVE_EXECUTION
            and not settings.TEE_ALLOW_LIVE_CONNECTORS
        ):
            reasons.append(
                "TEE_LIVE_CONNECTOR_BLOCKED: TEE mode blocks live cloud connector execution unless explicitly allowed."
            )

        if reasons:
            return TeeGateResult(decision="DENY", reason_codes=reasons, summary=summary)
        return TeeGateResult(decision="PERMIT", reason_codes=[], summary=summary)

    def seal_execution_payload(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        self._refresh_runtime_state(force=False)
        if not settings.TEE_SEAL_PAYLOADS:
            return {"sealed": False, "reason": "TEE_SEALING_DISABLED"}
        if AESGCM is None:
            return {"sealed": False, "reason": "TEE_SEALING_CRYPTO_UNAVAILABLE"}
        if settings.TEE_KEY_RELEASE_REQUIRE_ATTESTATION and not self.attestation_valid():
            return {"sealed": False, "reason": "TEE_SEALING_ATTESTATION_INVALID"}

        key_result = key_broker.release_key(
            attestation_context=self._attestation_context(),
            require_fresh=False,
        )
        if not key_result.ok or len(key_result.key) != 32:
            return {
                "sealed": False,
                "reason": "TEE_KEY_RELEASE_FAILED",
                "errors": list(key_result.errors),
                "key_release_source": key_result.source,
            }

        plaintext = json.dumps(payload, sort_keys=True, ensure_ascii=True).encode("utf-8")
        nonce = secrets.token_bytes(12)
        aad = f"{settings.TEE_INTERFACE_ID}:{key_result.key_id}".encode("utf-8")
        ciphertext = AESGCM(key_result.key).encrypt(nonce, plaintext, aad)
        return {
            "sealed": True,
            "alg": "AES-256-GCM",
            "key_id": key_result.key_id or settings.TEE_SEAL_KEY_ID,
            "interface_id": settings.TEE_INTERFACE_ID,
            "aad": f"{settings.TEE_INTERFACE_ID}:{key_result.key_id or settings.TEE_SEAL_KEY_ID}",
            "nonce_b64": base64.urlsafe_b64encode(nonce).decode("utf-8"),
            "ciphertext_b64": base64.urlsafe_b64encode(ciphertext).decode("utf-8"),
            "key_release_source": key_result.source,
            "attestation_sha256": self._attestation.attestation_sha256 if self._attestation else "",
            "measurement": self._attestation.measurement if self._attestation else "",
        }


trusted_execution_runtime = TrustedExecutionRuntime()

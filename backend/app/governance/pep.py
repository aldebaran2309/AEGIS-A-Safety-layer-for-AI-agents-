import hashlib
import hmac
import json
import time
from typing import Any, Dict, List, Optional

from app.governance.blast_radius import calculate_blast_radius
from app.governance.pdp import evaluate_policy
from app.governance.risk_engine import calculate_risk
from app.okf import get_okf_repository
from app.shared.audit import append_event
from app.shared.boundary_guard import evaluate_boundary
from app.shared.config import settings
from app.shared.provider_registry import normalize_provider
from app.shared.tee import trusted_execution_runtime
from app.shared.state_store import state_store

# Versioned policy stamp for auditability/change-control.
POLICY_VERSION = "aegis-policy-v2.1"

# Signing key loaded from env/secret manager.
SECRET_KEY = settings.JIT_SECRET


def generate_action_hash(action_id: str, commands: List[str]) -> str:
    canonical = json.dumps(
        {"action_id": action_id, "commands": list(commands)},
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _now_epoch() -> int:
    return int(time.time())


def register_pending_proposal(
    action_hash: str,
    incident_id: str,
    action_id: str,
    action_name: str,
    tenant_id: str = "default",
) -> Dict:
    """
    Register a consent-gated remediation in durable storage.
    Scope is strictly (incident_id, action_id, action_hash).
    """
    state_store.cleanup_expired_pending()
    created_at = _now_epoch()
    pending = state_store.register_pending(
        action_hash=action_hash,
        incident_id=incident_id,
        action_id=action_id,
        action_name=action_name,
        tenant_id=tenant_id,
        created_at=created_at,
        expires_at=created_at + settings.JIT_TOKEN_TTL,
    )
    append_event(
        agent_id="PEP",
        event_type="CONSENT_GATE_OPENED",
        details={
            "incident_id": incident_id,
            "action_id": action_id,
            "action_name": action_name,
            "expires_at_epoch": pending["expires_at"],
            "tenant_id": tenant_id,
            "policy_version": POLICY_VERSION,
        },
        action_hash=action_hash,
    )
    return pending


def get_pending_proposal(
    action_hash: str,
    incident_id: str,
    action_id: str,
    tenant_id: str = "default",
) -> Optional[Dict]:
    return state_store.get_pending(
        action_hash=action_hash,
        incident_id=incident_id,
        action_id=action_id,
        tenant_id=tenant_id,
    )


def consume_pending_proposal(
    action_hash: str,
    incident_id: str,
    action_id: str,
    tenant_id: str = "default",
) -> None:
    state_store.consume_pending(
        action_hash=action_hash,
        incident_id=incident_id,
        action_id=action_id,
        tenant_id=tenant_id,
    )


def _digest_token(token: str) -> str:
    return hashlib.sha256((token or "").encode("utf-8")).hexdigest()


def is_jit_token_replayed(token: str) -> bool:
    return state_store.token_digest_used(_digest_token(token))


def mark_jit_token_used(
    token: str,
    action_hash: str,
    incident_id: str,
    action_id: str,
    tenant_id: str = "default",
) -> bool:
    return state_store.mark_token_digest_used(
        token_digest=_digest_token(token),
        action_hash=action_hash,
        incident_id=incident_id,
        action_id=action_id,
        tenant_id=tenant_id,
    )


def generate_jit_token(
    action_hash: str,
    incident_id: str,
    action_id: str,
    decision: str,
    tenant_id: str = "default",
) -> str:
    expires_at = int(time.time() + settings.JIT_TOKEN_TTL)
    payload = f"{action_hash}:{incident_id}:{action_id}:{tenant_id}:{decision}:{expires_at}"
    signature = hmac.new(SECRET_KEY.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}.{signature}"


def sign_consent(
    action_hash: str,
    incident_id: str,
    action_id: str,
    approver: str,
    approved: bool,
    tenant_id: str = "default",
) -> str:
    payload = f"{action_hash}:{incident_id}:{action_id}:{tenant_id}:{approver}:{int(approved)}"
    return hmac.new(SECRET_KEY.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()


def verify_consent_signature(
    action_hash: str,
    incident_id: str,
    action_id: str,
    approver: str,
    approved: bool,
    signature: str,
    tenant_id: str = "default",
) -> bool:
    expected = sign_consent(
        action_hash,
        incident_id,
        action_id,
        approver,
        approved,
        tenant_id=tenant_id,
    )
    return hmac.compare_digest(expected, signature or "")


def verify_jit_token(
    token: str,
    action_hash: str,
    incident_id: str,
    action_id: str,
    tenant_id: str = "default",
) -> bool:
    """Verify JIT token authenticity, scope, and expiration."""
    try:
        parts = token.split(".")
        if len(parts) != 2:
            return False
        payload, signature = parts[0], parts[1]

        expected_sig = hmac.new(SECRET_KEY.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(signature, expected_sig):
            return False

        fields = payload.split(":")
        if len(fields) == 6:
            token_hash, token_incident_id, token_action_id, token_tenant_id, decision, expires_at = fields
        elif len(fields) == 5:
            # Backward compatibility for pre-tenant tokens.
            token_hash, token_incident_id, token_action_id, decision, expires_at = fields
            token_tenant_id = settings.DEFAULT_TENANT_ID
        else:
            return False
        if token_hash != action_hash:
            return False
        if token_incident_id != incident_id or token_action_id != action_id:
            return False
        if token_tenant_id != (tenant_id or settings.DEFAULT_TENANT_ID):
            return False
        if float(expires_at) < time.time():
            return False
        return decision == "PERMIT"
    except Exception:
        return False


def record_consent(
    action_hash: str,
    approver: str,
    approved: bool,
    incident_id: Optional[str] = None,
    action_id: Optional[str] = None,
    tenant_id: str = "default",
) -> Dict:
    """
    Record consent bound to action hash + incident + action id + approver.
    """
    if not incident_id or not action_id:
        raise ValueError("incident_id and action_id are required for durable consent records")

    timestamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    signature = sign_consent(
        action_hash=action_hash,
        incident_id=incident_id,
        action_id=action_id,
        approver=approver,
        approved=approved,
        tenant_id=tenant_id,
    )
    consent_data = state_store.record_consent(
        action_hash=action_hash,
        incident_id=incident_id,
        action_id=action_id,
        tenant_id=tenant_id,
        approver=approver,
        approved=approved,
        timestamp=timestamp,
        signature=signature,
    )

    append_event(
        agent_id="ConsentGateway",
        event_type="HUMAN_CONSENT_RECORDED",
        details={
            "action_hash": action_hash,
            "approver": approver,
            "approved": approved,
            "incident_id": incident_id,
            "action_id": action_id,
            "tenant_id": tenant_id,
            "policy_version": POLICY_VERSION,
        },
        action_hash=action_hash,
    )
    return consent_data


def _deny_verdict(
    action_id: str,
    action_name: str,
    action_hash: str,
    reason: str,
    incident_id: Optional[str] = None,
    tenant_id: str = "default",
) -> Dict:
    return {
        "action_id": action_id,
        "action_name": action_name,
        "action_hash": action_hash,
        "incident_id": incident_id or "",
        "tenant_id": tenant_id or settings.DEFAULT_TENANT_ID,
        "decision": "DENY",
        "reason_codes": [reason],
        "blast_radius": None,
        "risk": None,
        "required_approver_role": None,
        "token": None,
        "policy_version": POLICY_VERSION,
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }


def evaluate_action(
    action_id: str,
    action_name: str,
    action_type: str,
    commands: List[str],
    environment: str,
    target_service: str,
    reversibility: str,
    compliance_tags: List[str],
    incident_id: Optional[str] = None,
    provider: str = "generic",
    metadata: Optional[Dict[str, Any]] = None,
) -> Dict:
    """
    Policy Enforcement Point (PEP).
    Fails closed on any evaluation error.
    """
    try:
        action_hash = generate_action_hash(action_id, commands)
    except Exception:
        tenant = settings.DEFAULT_TENANT_ID
        if isinstance(metadata, dict):
            tenant = str(metadata.get("tenant_id") or metadata.get("tenant") or settings.DEFAULT_TENANT_ID).strip()
        return _deny_verdict(
            action_id,
            action_name,
            "0" * 64,
            "FAILSAFE_DENY: Unable to compute action identity.",
            incident_id=incident_id,
            tenant_id=tenant or settings.DEFAULT_TENANT_ID,
        )

    try:
        blast_radius = calculate_blast_radius(target_service, environment, reversibility)
        risk = calculate_risk(action_type, blast_radius["score"])
        env_norm = (environment or "").strip().lower()
        provider_requested = (provider or "generic").strip().lower()
        provider_norm = normalize_provider(provider_requested)
        boundary_eval = evaluate_boundary(
            provider=provider_norm,
            environment=environment,
            metadata=metadata or {},
        )
        normalized_metadata = dict(boundary_eval.normalized_metadata)
        tenant_id = normalized_metadata.get("tenant_id") or settings.DEFAULT_TENANT_ID
        tee_gate = trusted_execution_runtime.evaluate_gate(
            environment=environment,
            metadata=normalized_metadata,
        )
        if tee_gate.decision == "DENY":
            deny = _deny_verdict(
                action_id,
                action_name,
                action_hash,
                tee_gate.reason_codes[0]
                if tee_gate.reason_codes
                else "TEE_POLICY_DENY: Trusted execution policy denied this action.",
                incident_id=incident_id,
                tenant_id=tenant_id,
            )
            deny["reason_codes"] = list(tee_gate.reason_codes or deny["reason_codes"])
            deny["provider"] = provider_norm
            deny["provider_requested"] = provider_requested
            deny["metadata"] = normalized_metadata
            deny["trusted_execution"] = tee_gate.summary
            return deny

        okf_repo = get_okf_repository()
        policy_context = okf_repo.get_policy_context(environment=environment)
        if env_norm == "production" and not policy_context.get("ready", False):
            reason = "OKF_POLICY_NOT_READY: Production governance requires trusted and signed OKF policy documents."
            deny = _deny_verdict(
                action_id,
                action_name,
                action_hash,
                reason,
                incident_id=incident_id,
                tenant_id=tenant_id,
            )
            deny["policy_documents"] = policy_context.get("policy_documents", [])
            return deny
        if env_norm == "production" and policy_context.get("require_incident_scope", True) and not incident_id:
            reason = "INCIDENT_SCOPE_REQUIRED: Signed OKF production policy requires incident_id scope."
            deny = _deny_verdict(
                action_id,
                action_name,
                action_hash,
                reason,
                incident_id=incident_id,
                tenant_id=tenant_id,
            )
            deny["policy_documents"] = policy_context.get("policy_documents", [])
            return deny

        action_template = None
        if env_norm == "production" and policy_context.get("require_action_template", True):
            action_template = okf_repo.get_action_template(
                action_type=action_type,
                environment=environment,
            )
            if not action_template:
                reason = (
                    "ACTION_TEMPLATE_MISSING: No trusted and signed OKF action_template available "
                    f"for action_type '{action_type}' in production."
                )
                deny = _deny_verdict(
                    action_id,
                    action_name,
                    action_hash,
                    reason,
                    incident_id=incident_id,
                    tenant_id=tenant_id,
                )
                deny["policy_documents"] = policy_context.get("policy_documents", [])
                return deny
            template_reversibility = str(action_template.get("reversibility", "")).strip().lower()
            if template_reversibility and template_reversibility != (reversibility or "").strip().lower():
                reason = (
                    "ACTION_TEMPLATE_MISMATCH: Proposed reversibility does not match signed OKF action template."
                )
                deny = _deny_verdict(
                    action_id,
                    action_name,
                    action_hash,
                    reason,
                    incident_id=incident_id,
                    tenant_id=tenant_id,
                )
                deny["policy_documents"] = policy_context.get("policy_documents", [])
                deny["action_template"] = action_template
                return deny
            allowed_providers = [
                str(p).strip().lower()
                for p in (action_template.get("allowed_providers", []) or [])
                if str(p).strip()
            ]
            if allowed_providers and provider_norm not in allowed_providers:
                reason = (
                    "ACTION_TEMPLATE_PROVIDER_NOT_ALLOWED: "
                    f"Provider '{provider_norm}' is not in signed OKF template allowlist {allowed_providers}."
                )
                deny = _deny_verdict(
                    action_id,
                    action_name,
                    action_hash,
                    reason,
                    incident_id=incident_id,
                    tenant_id=tenant_id,
                )
                deny["policy_documents"] = policy_context.get("policy_documents", [])
                deny["action_template"] = action_template
                return deny
            denied_terms = [
                str(term).strip().lower()
                for term in (action_template.get("denied_command_terms", []) or [])
                if str(term).strip()
            ]
            if denied_terms:
                for cmd in commands or []:
                    cmd_l = str(cmd).lower()
                    if any(term in cmd_l for term in denied_terms):
                        reason = (
                            "ACTION_TEMPLATE_COMMAND_DENYLIST_HIT: "
                            f"Command violates signed OKF denylist terms {denied_terms}."
                        )
                        deny = _deny_verdict(
                            action_id,
                            action_name,
                            action_hash,
                            reason,
                            incident_id=incident_id,
                            tenant_id=tenant_id,
                        )
                        deny["policy_documents"] = policy_context.get("policy_documents", [])
                        deny["action_template"] = action_template
                        return deny

        if boundary_eval.decision == "DENY":
            deny = _deny_verdict(
                action_id,
                action_name,
                action_hash,
                boundary_eval.reason_codes[0]
                if boundary_eval.reason_codes
                else "BOUNDARY_POLICY_DENY: Data-boundary policy denied this action.",
                incident_id=incident_id,
                tenant_id=tenant_id,
            )
            deny["reason_codes"] = list(boundary_eval.reason_codes or deny["reason_codes"])
            deny["policy_documents"] = policy_context.get("policy_documents", [])
            deny["action_template"] = action_template or {}
            deny["provider"] = provider_norm
            deny["provider_requested"] = provider_requested
            deny["metadata"] = normalized_metadata
            return deny

        policy_verdict = evaluate_policy(
            environment=environment,
            action_type=action_type,
            risk=risk["risk_level"],
            reversibility=reversibility,
            compliance_tags=compliance_tags,
            blast_radius_score=blast_radius["score"],
            policy_context=policy_context,
        )

        decision = policy_verdict["decision"]
        reason_codes = list(policy_verdict["reason_codes"])
        required_approver_role = policy_verdict["required_approver_role"]
        if tee_gate.reason_codes:
            reason_codes.extend(tee_gate.reason_codes)
        if boundary_eval.reason_codes:
            reason_codes.extend(boundary_eval.reason_codes)
        if boundary_eval.decision == "CONSENT_NEEDED" and decision == "PERMIT":
            decision = "CONSENT_NEEDED"
            reason_codes.append(
                "BOUNDARY_CONSENT_REQUIRED: Data-boundary policy requires human approval before execution."
            )

        # Consent override: scoped to THIS incident/action and consumed once.
        if decision == "CONSENT_NEEDED":
            if not incident_id:
                reason_codes.append(
                    "CONSENT_CONTEXT_MISSING: Incident context required before consent can permit execution."
                )
            else:
                consent = state_store.get_consent(
                    action_hash=action_hash,
                    incident_id=incident_id,
                    action_id=action_id,
                    tenant_id=tenant_id,
                )
                if consent:
                    sig_ok = verify_consent_signature(
                        action_hash=action_hash,
                        incident_id=incident_id,
                        action_id=action_id,
                        approver=consent.get("approver", ""),
                        approved=consent.get("approved", False),
                        signature=consent.get("signature", ""),
                        tenant_id=tenant_id,
                    )
                    if not sig_ok:
                        reason_codes.append(
                            "CONSENT_SIGNATURE_INVALID: Stored consent failed integrity check; staying gated."
                        )
                    elif consent.get("consumed", False):
                        reason_codes.append(
                            "CONSENT_ALREADY_CONSUMED: Stored consent has already been used to mint a token."
                        )
                    elif consent.get("approved", False):
                        decision = "PERMIT"
                        reason_codes.append(
                            f"HUMAN_CONSENT_GRANTED: Approved by {consent['approver']} at {consent['timestamp']}."
                        )
                        state_store.consume_consent(
                            action_hash=action_hash,
                            incident_id=incident_id,
                            action_id=action_id,
                            tenant_id=tenant_id,
                        )
                    else:
                        decision = "DENY"
                        reason_codes.append(
                            f"HUMAN_CONSENT_REJECTED: Explicitly rejected by {consent['approver']}."
                        )

        token = None
        if decision == "PERMIT":
            if not incident_id:
                decision = "DENY"
                reason_codes.append(
                    "INCIDENT_CONTEXT_REQUIRED: Refusing to mint execution token without incident scope."
                )
            else:
                token = generate_jit_token(
                    action_hash=action_hash,
                    incident_id=incident_id,
                    action_id=action_id,
                    decision="PERMIT",
                    tenant_id=tenant_id,
                )

        verdict = {
            "action_id": action_id,
            "action_name": action_name,
            "action_hash": action_hash,
            "incident_id": incident_id or "",
            "tenant_id": tenant_id,
            "decision": decision,
            "reason_codes": reason_codes,
            "blast_radius": blast_radius,
            "risk": risk,
            "required_approver_role": required_approver_role,
            "token": token,
            "policy_version": POLICY_VERSION,
            "policy_documents": policy_verdict.get("policy_documents", policy_context.get("policy_documents", [])),
            "action_template": action_template or {},
            "provider": provider_norm,
            "provider_requested": provider_requested,
            "metadata": normalized_metadata,
            "trusted_execution": tee_gate.summary,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }

        append_event(
            agent_id="PEP",
            event_type="POLICY_EVALUATION",
            details={
                "incident_id": incident_id or "",
                "action_id": action_id,
                "action_name": action_name,
                "decision": decision,
                "reason_codes": reason_codes,
                "risk_score": risk["risk_score"],
                "blast_radius_score": blast_radius["score"],
                "provider": provider_norm,
                "provider_requested": provider_requested,
                "metadata": normalized_metadata,
                "trusted_execution": tee_gate.summary,
                "policy_documents": verdict.get("policy_documents", []),
                "action_template_id": (action_template or {}).get("id", ""),
                "tenant_id": tenant_id,
                "policy_version": POLICY_VERSION,
            },
            action_hash=action_hash,
        )
        return verdict
    except Exception as exc:
        tenant_for_error = settings.DEFAULT_TENANT_ID
        if isinstance(metadata, dict):
            tenant_for_error = (
                str(metadata.get("tenant_id") or metadata.get("tenant") or settings.DEFAULT_TENANT_ID).strip()
                or settings.DEFAULT_TENANT_ID
            )
        verdict = _deny_verdict(
            action_id,
            action_name,
            action_hash,
            f"FAILSAFE_DENY: Governance evaluation error ({type(exc).__name__}).",
            incident_id=incident_id,
            tenant_id=tenant_for_error,
        )
        try:
            append_event(
                agent_id="PEP",
                event_type="POLICY_EVALUATION_ERROR",
                details={
                    "incident_id": incident_id or "",
                    "action_id": action_id,
                    "error": str(exc),
                    "decision": "DENY",
                    "provider": normalize_provider((provider or "generic").strip().lower()),
                    "provider_requested": (provider or "generic").strip().lower(),
                    "tenant_id": tenant_for_error,
                    "policy_version": POLICY_VERSION,
                },
                action_hash=action_hash,
            )
        except Exception:
            pass
        return verdict

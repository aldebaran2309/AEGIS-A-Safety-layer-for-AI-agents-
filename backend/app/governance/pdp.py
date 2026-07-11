from typing import Any, Dict, List, Optional


def _contains_denied_tag(compliance_tags: List[str], deny_terms: List[str]) -> Optional[str]:
    lower_tags = [str(tag).lower() for tag in compliance_tags or []]
    for tag in lower_tags:
        for term in deny_terms:
            if term in tag:
                return tag
    return None


def evaluate_policy(
    environment: str,
    action_type: str,
    risk: str,
    reversibility: str,
    compliance_tags: List[str],
    blast_radius_score: Optional[int] = None,
    policy_context: Optional[Dict[str, Any]] = None,
) -> Dict:
    """
    Evaluates policy checks to return a decision: PERMIT, DENY, or CONSENT_NEEDED.

    In production, policy behavior is OKF-driven via `policy_context`.
    """
    decision = "PERMIT"
    reason_codes: List[str] = []
    required_approver_role = None
    ttl = 300  # Token TTL in seconds

    env = (environment or "").strip().lower()
    risk_level = (risk or "").strip().lower()
    reverse_state = (reversibility or "").strip().lower()

    if env == "production":
        if not policy_context or not policy_context.get("ready", False):
            return {
                "decision": "DENY",
                "reason_codes": [
                    "OKF_POLICY_CONTEXT_MISSING: Trusted/signed OKF policy bundle is required for production decisions."
                ],
                "required_approver_role": None,
                "ttl": ttl,
            }

        deny_terms = [
            str(term).strip().lower()
            for term in policy_context.get("deny_compliance_terms", ["violation", "non_compliant"])
            if str(term).strip()
        ]
        consent_risks = [
            str(level).strip().lower()
            for level in policy_context.get("consent_required_risks", ["medium", "high", "critical"])
            if str(level).strip()
        ]
        required_approver_role = policy_context.get("required_approver_role", "CAB_or_SRE_Lead")
        ttl = int(policy_context.get("token_ttl_seconds", ttl))
        blast_threshold = int(policy_context.get("blast_radius_consent_threshold", 50))

        # 1. Hard-deny checks
        matched_tag = _contains_denied_tag(compliance_tags or [], deny_terms)
        if matched_tag:
            decision = "DENY"
            reason_codes.append(
                f"COMPLIANCE_VIOLATION: Action triggers denied compliance tag '{matched_tag}' by OKF policy."
            )

        if (
            decision != "DENY"
            and policy_context.get("deny_irreversible_in_prod", True)
            and reverse_state == "irreversible"
        ):
            decision = "DENY"
            reason_codes.append("IRREVERSIBLE_ACTION_IN_PROD: Denied by signed OKF production guardrails.")

        # 2. Consent checks for reversible risky actions
        if decision != "DENY":
            needs_consent = False
            if risk_level in consent_risks:
                needs_consent = True
                reason_codes.append(
                    "RISK_EVALUATION_CONSENT_REQUIRED: Risk level requires approval per OKF approval matrix."
                )
            if blast_radius_score is not None and int(blast_radius_score) >= blast_threshold:
                needs_consent = True
                reason_codes.append(
                    f"BLAST_RADIUS_CONSENT_REQUIRED: Blast radius {blast_radius_score} >= {blast_threshold} threshold."
                )
            if needs_consent:
                decision = "CONSENT_NEEDED"

        if decision == "PERMIT":
            reason_codes.append(
                "POLICY_CHECK_PASSED: Action conforms to signed OKF policy constraints and approval matrix."
            )

        return {
            "decision": decision,
            "reason_codes": reason_codes,
            "required_approver_role": required_approver_role if decision == "CONSENT_NEEDED" else None,
            "ttl": ttl,
            "policy_documents": policy_context.get("policy_documents", []),
        }

    # Non-production fallback policy
    if reverse_state == "irreversible":
        decision = "CONSENT_NEEDED"
        reason_codes.append("NON_PROD_IRREVERSIBLE_REQUIRES_CONSENT: Safety gate in non-production.")
        required_approver_role = "CAB_or_SRE_Lead"
    else:
        reason_codes.append("POLICY_CHECK_PASSED_NON_PROD: Non-production action permitted.")

    return {
        "decision": decision,
        "reason_codes": reason_codes,
        "required_approver_role": required_approver_role,
        "ttl": ttl,
        "policy_documents": [],
    }

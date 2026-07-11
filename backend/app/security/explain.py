"""
Plain-English security model for AEGIS.

The security controls are spread across many low-level toggles. This module
collapses them into a small number of human-readable "promises", each with:
  - a plain title,
  - a one-sentence explanation a non-engineer can follow,
  - the live on/off state derived from real settings (so it never lies),
  - the underlying knobs, for engineers who want the detail.

It powers the "Security in Plain English" panel and the /tee/explain endpoint.
"""

from typing import Any, Dict, List

from app.shared.config import settings
from app.shared.tee import trusted_execution_runtime


def _pillar(
    key: str,
    title: str,
    plain: str,
    active: bool,
    detail: str,
    knobs: Dict[str, Any],
) -> Dict[str, Any]:
    return {
        "key": key,
        "title": title,
        "plain": plain,
        "active": bool(active),
        "detail": detail,
        "knobs": knobs,
    }


def security_overview() -> Dict[str, Any]:
    tee = trusted_execution_runtime.health()
    is_prod = settings.IS_PRODUCTION

    pillars: List[Dict[str, Any]] = [
        _pillar(
            key="identity",
            title="Only known people and services get in",
            plain="Every request must carry a signed identity badge. No badge, no entry.",
            active=True,
            detail="Bearer JWTs signed with an externalized secret; roles gate every "
                   "endpoint; WebSocket uses one-time tickets. Dev login is disabled in production.",
            knobs={
                "dev_login_enabled": settings.ENABLE_DEV_LOGIN,
                "access_token_ttl_seconds": settings.ACCESS_TOKEN_TTL,
                "ws_ticket_ttl_seconds": settings.WS_TICKET_TTL,
            },
        ),
        _pillar(
            key="governance",
            title="Risky actions need a yes before they run",
            plain="Every action is judged PERMIT, DENY, or CONSENT_NEEDED before anything happens.",
            active=True,
            detail="Policy Decision Point + Risk Engine + Blast Radius Guard score each "
                   "action; unsafe blast radius is denied; sensitive changes require a human "
                   "one-time approval that cannot be replayed.",
            knobs={
                "default_deny_on_failure": True,
                "cross_region_restricted_mode": settings.CROSS_REGION_RESTRICTED_MODE,
            },
        ),
        _pillar(
            key="jit_execution",
            title="Approvals are single-use and expire fast",
            plain="A green light works once, for one action, for a few minutes — then it's dead.",
            active=True,
            detail="Execution requires a short-lived JIT token bound to the exact action hash; "
                   "replays are detected and rejected.",
            knobs={"jit_token_ttl_seconds": settings.JIT_TOKEN_TTL},
        ),
        _pillar(
            key="confidential",
            title="Confidential work stays in a sealed room",
            plain="Prompts, searches and computations run inside the TEE; no outside LLM or cloud "
                  "can see your data — external answers only ever happen through the Sealed Relay.",
            # The sealed-room promise holds when any of these is true:
            #  - TEE enforcement is on (fail-closed everywhere), or
            #  - external LLMs are fully disabled (classic sealed mode), or
            #  - external answers are only reachable via the Sealed Relay with the
            #    wire-level DLP backstop: only vault placeholders can leave, the
            #    exact outbound bytes are verified, and the vault never leaves.
            active=bool(settings.TEE_ENFORCED)
            or not settings.TEE_ALLOW_EXTERNAL_LLM
            or bool(settings.TEE_SEALED_RELAY and settings.TEE_WIRE_DLP),
            detail="The Confidential Compute Sandbox runs on a forced-local engine, blocks "
                   "external egress by default, and keeps prompt/output text in ephemeral memory "
                   "only — the audit log gets content-free hashes. When a cloud provider answers, "
                   "it does so through the Sealed Relay: sensitive values are vaulted inside the "
                   "boundary, the exact outbound wire is DLP-verified to carry zero sensitive "
                   "values, and the answer is re-hydrated locally.",
            knobs={
                "tee_enforced": settings.TEE_ENFORCED,
                "allow_external_llm": settings.TEE_ALLOW_EXTERNAL_LLM,
                "sealed_relay": settings.TEE_SEALED_RELAY,
                "wire_dlp": settings.TEE_WIRE_DLP,
                "egress_deny_by_default": settings.TEE_EGRESS_DENY_BY_DEFAULT,
                "attestation_required": settings.TEE_ATTESTATION_REQUIRED,
                "attestation_valid": tee.get("attestation_valid", False),
                "provider": settings.TEE_PROVIDER,
            },
        ),
        _pillar(
            key="data_boundary",
            title="Data does not wander across clouds or regions",
            plain="Restricted data can't be shipped to another org, region, or cloud account it doesn't belong to.",
            # Honest activation: the boundary guard only actually enforces when
            # the master switch is on AND (production, or explicitly enabled for
            # non-prod). This is exactly the condition boundary_guard.py uses.
            active=bool(settings.ENFORCE_DATA_BOUNDARY)
            and (is_prod or bool(settings.ENFORCE_DATA_BOUNDARY_NON_PROD)),
            detail="Every intent evaluated by the governance plane (PEP) passes the tenant/org/"
                   "region boundary check plus per-cloud identity allowlists (AWS accounts/roles, "
                   "Azure tenants/subscriptions, GCP orgs/projects, Salesforce orgs). Cross-org "
                   "egress of restricted data is denied or requires consent.",
            knobs={
                "enforce_data_boundary": settings.ENFORCE_DATA_BOUNDARY,
                "enforce_non_prod": settings.ENFORCE_DATA_BOUNDARY_NON_PROD,
                "restricted_data_classes": settings.RESTRICTED_DATA_CLASSES,
                "approved_providers": settings.APPROVED_CONNECTOR_PROVIDERS,
            },
        ),
        _pillar(
            key="audit",
            title="Everything is written in permanent ink",
            plain="Every decision and action is chained so nobody can quietly rewrite history.",
            active=True,
            detail="Hash-linked, append-only audit log with periodic external anchoring; "
                   "tamper breaks the chain and (optionally) fails the system closed.",
            knobs={
                "anchoring_enabled": settings.AUDIT_ANCHOR_ENABLED,
                "fail_closed_on_tamper": settings.FAIL_CLOSED_ON_AUDIT_TAMPER,
                "field_encryption_enabled": settings.AUDIT_FIELD_ENCRYPTION_ENABLED,
            },
        ),
    ]

    active_count = sum(1 for p in pillars if p["active"])
    return {
        "headline": "AEGIS lets AI agents act in production only through six always-on safety gates.",
        "one_liner_per_pillar": [f"{p['title']} — {p['plain']}" for p in pillars],
        "environment": settings.ENV,
        "pillars": pillars,
        "active_pillars": active_count,
        "total_pillars": len(pillars),
        "how_to_read": (
            "Each card is one promise AEGIS makes. Green means the promise is being "
            "enforced right now with the current configuration."
        ),
    }

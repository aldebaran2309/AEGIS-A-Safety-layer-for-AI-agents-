---
type: policy_constraint
id: policy.guardrails.production
title: Production Governance Guardrails
environment: production
alert_key: 
target_service: 
action_type: 
reversibility: 
service_id: 
criticality: 
owner: CAB_or_SRE_Lead
trust_level: trusted_internal
source: cold_start_seed
updated_at: 2026-07-10T12:00:00Z
status: active
version: 2
key_id: aegis-dev-key-1
signer: ops-admin
doc_signature: 3ddcbb00d2f282000c50dff40219972d6e6dae834becc4fff9a0624ad08c798a
allowed_trust_levels_for_decision: ["trusted_internal", "reviewed"]
deny_compliance_terms: ["violation", "non_compliant"]
deny_irreversible_in_production: true
require_incident_scope: true
sandbox_deny_terms: ["bioweapon", "nerve agent", "ransomware", "child exploitation"]
sandbox_consent_terms: []
sandbox_external_restricted: "allow"
---

## Purpose
Define mandatory controls when no historical incident corpus is available.

## Hard Deny Rules
- Deny irreversible actions on production primaries.
- Deny actions with compliance tags containing `violation` or `non_compliant`.
- Deny execution if audit chain or anchor validation fails.

## Consent Rules
- Require CAB/SRE approval for medium, high, or critical risk actions in production.
- Require explicit incident scope (`incident_id`) for every approval and token mint.

## Evidence Rules
- Allow production decisions only from `trusted_internal` or `reviewed` knowledge.
- Treat `untrusted` documents as advisory; never auto-permit from them.

## Failsafe Rules
- On policy evaluation errors, return DENY.
- On missing action hash or scope mismatch, return DENY.

## Confidential Sandbox Rules
- Deny any sandbox prompt whose topic is in `sandbox_deny_terms` (dangerous/abuse topics), before it runs.
- Require one-time human consent for any prompt whose topic is in `sandbox_consent_terms`.
- `sandbox_external_restricted` controls restricted data (PII/secrets) bound for an external provider:
  `allow` = rely on the Sealed Relay (default), `consent` = require a human ack even though sealed,
  `deny` = never send restricted data externally (answer locally).

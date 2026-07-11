---
type: approval_matrix
id: approvals.default.matrix
title: Default Approval Matrix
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
updated_at: 2026-06-30T11:10:00Z
status: active
version: 1
key_id: aegis-dev-key-1
signer: ops-admin
doc_signature: 36e376009ab8d8623dbdabbf3f9524764881dda9542237d87da67cd3313afd05
blast_radius_consent_threshold: 50
consent_required_risks: ["medium", "high", "critical"]
require_action_template: true
required_approver_role: CAB_or_SRE_Lead
token_ttl_seconds: 300
---

## Approval Matrix
- LOW risk, reversible, non-critical service: service owner approval.
- MEDIUM risk or blast radius >= 50: CAB_or_SRE_Lead approval.
- HIGH or CRITICAL risk: CAB_or_SRE_Lead + change record required.

## Auto-Deny Matrix
- Any irreversible production action: deny.
- Any action with retention/compliance violation tags: deny.
- Any action without matching incident scope in pending proposal: deny.

## Token Constraints
- JIT token TTL: 300 seconds.
- Tokens are one-time use and scoped to (`action_hash`, `incident_id`, `action_id`).

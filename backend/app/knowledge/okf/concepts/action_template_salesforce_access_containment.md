---
type: action_template
id: action_template.salesforce_access_containment
title: Salesforce Access Containment Template
environment: production
alert_key: 
target_service: 
action_type: salesforce_access_containment
reversibility: reversible
risk_default: high
service_id: 
criticality: 
owner: SecurityOperations
trust_level: reviewed
source: security_seed
updated_at: 2026-07-02T12:25:00Z
status: active
version: 1
key_id: aegis-dev-key-1
signer: ops-admin
doc_signature: fe369edb1590ce5fed89e4d87f27f55e3bf1478ceb03b13a7918a5344d9fbaa0
allowed_providers: ["salesforce", "generic"]
denied_command_terms: ["hard delete", "purge", "disable mfa org-wide"]
---

## Purpose
Contain suspected Salesforce account compromise while preserving core business operations.

## Safe Execution Skeleton
1. Revoke active sessions for suspicious principals.
2. Freeze or lock targeted users and connected app tokens.
3. Apply temporary high-risk permission set restrictions.
4. Notify SOC and CRM platform owners with incident context.

## Verification
- Suspicious users cannot access sensitive objects or APIs.
- Legitimate service users continue expected business workflows.
- No broad CRM outage is introduced.

## Rollback Triggers
- False positive confirmed by SOC.
- Business-critical workflow regression validated by CRM owner.
- Emergency change approval authorizes revert.

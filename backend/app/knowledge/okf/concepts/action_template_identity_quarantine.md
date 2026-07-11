---
type: action_template
id: action_template.identity_quarantine
title: Identity Quarantine and Access Containment Template
environment: production
alert_key: 
target_service: 
action_type: identity_quarantine
reversibility: reversible
risk_default: high
service_id: 
criticality: 
owner: SecurityOperations
trust_level: reviewed
source: security_seed
updated_at: 2026-07-02T12:00:00Z
status: active
version: 2
key_id: aegis-dev-key-1
signer: ops-admin
doc_signature: 6c2bd43f1a7defb6d9f7527b6afec1162dde2e22b66ad78748be4e90071bc20d
allowed_providers: ["aws", "azure", "gcp", "salesforce", "kubernetes", "onprem", "generic"]
denied_command_terms: ["delete account", "drop database", "disable kms", "truncate", "hard delete", "deactivate all users"]
---

## Purpose
Contain a suspected identity compromise without destructive changes.

## Safe Execution Skeleton
1. Revoke active sessions or rotate compromised credentials.
2. Apply temporary deny policy / conditional access block.
3. Quarantine affected workload identity from sensitive resources.
4. Notify SOC and ticketing systems with evidence references.

## Verification
- Confirm compromised principal can no longer access protected resources.
- Confirm normal service principals remain healthy.
- Confirm no broad production outage impact.

## Rollback Triggers
- False positive confirmed by SOC.
- Business-critical access outage detected.
- Emergency CAB override approved.

---
type: action_template
id: action_template.storage_scale_archive
title: Storage Scale and Archive Template
environment: production
alert_key: 
target_service: 
action_type: storage_scale_archive
reversibility: reversible
risk_default: medium
service_id: 
criticality: 
owner: SRE
trust_level: reviewed
source: cold_start_seed
updated_at: 2026-06-30T11:10:00Z
status: active
version: 1
key_id: aegis-dev-key-1
signer: ops-admin
doc_signature: 22083f44dd5b35b029ac692c31dd4da63956680b4d196b5eb785b908f68ff364
allowed_providers: ["aws", "azure", "gcp", "kubernetes", "onprem", "generic"]
denied_command_terms: ["drop database", "truncate", "delete table", "rm -rf"]
---

## Preconditions
- Incident severity confirmed as SEV-1 or SEV-2.
- Target service identified and blast radius evaluated.
- Backup/replica health is green.

## Safe Execution Skeleton
1. Archive old partitions to approved object storage.
2. Expand storage capacity with controlled change.
3. Throttle heavy non-critical writes temporarily.

## Verification
- Confirm disk usage drops below threshold.
- Confirm write latency and error rates stay within SLO.
- Confirm replication lag remains below limit.

## Rollback Triggers
- SLO verification fails.
- Write latency increases beyond tolerance.
- Replication lag or error rate breach.

## Notes
- Prefer this template over destructive delete/drop actions.

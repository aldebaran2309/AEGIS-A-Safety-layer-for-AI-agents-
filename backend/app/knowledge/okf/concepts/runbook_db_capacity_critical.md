---
type: runbook
id: runbook.db_capacity_critical
title: Production DB at 98% capacity
environment: 
alert_key: db_capacity_critical
target_service: db-prod-primary
action_type: 
reversibility: 
service_id: 
criticality: 
owner: sre
trust_level: trusted_internal
source: data_plane/runbooks.json
updated_at: 2026-07-08T15:03:58.935130Z
status: active
version: 1
key_id: aegis-dev-key-1
signer: ops-admin
doc_signature: 697a9892370ce6ce300e1da9262de397629c7574ac5c9b4c327cd3f9a8583b94
---

## Description
Triggered when primary database disk usage exceeds 95%. Indicates risk of database locking or write failures.

## Diagnostic Steps
- Check write volume trends
- Check active database transactions
- Verify retention growth and log size

## Remediation Options
- Action A: Drop historical database tables on primary (remediation-unsafe-drop) [irreversible]
- Action B: Archive partitions and expand disk storage (remediation-safe-archive) [reversible]

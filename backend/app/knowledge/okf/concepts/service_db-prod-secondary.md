---
type: service_topology
id: service.db-prod-secondary
title: Production Database (Replica)
environment: production
alert_key: 
target_service: 
action_type: 
reversibility: 
service_id: db-prod-secondary
criticality: high
owner: platform
trust_level: trusted_internal
source: data_plane/cmdb.json
updated_at: 2026-07-08T15:03:58.935130Z
status: active
version: 1
key_id: aegis-dev-key-1
signer: ops-admin
doc_signature: 57ea616cfa9bcb5a80c9a3451e5209f6dcc0ff0d0095d95ca8539b2138a9935f
---

## Service Summary
Type: database

Status: healthy

## Dependencies
- db-prod-primary

## Metrics
- cpu_usage_pct: 30
- memory_usage_pct: 55
- disk_usage_pct: 90
- replication_lag_seconds: 0.5

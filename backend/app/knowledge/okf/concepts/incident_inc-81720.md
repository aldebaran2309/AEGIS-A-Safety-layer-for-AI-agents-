---
type: incident_postmortem
id: incident.INC-81720
title: Historical Incident INC-81720
environment: 
alert_key: db_capacity_critical
target_service: 
action_type: 
reversibility: 
service_id: 
criticality: 
owner: sre
trust_level: reviewed
source: data_plane/history.json
updated_at: 2026-07-08T15:03:58.935130Z
status: active
version: 1
key_id: aegis-dev-key-1
signer: ops-admin
doc_signature: 4c6c56a883f68b0b903cec2d2315267885f6417f1d91027f2cff4d67d0541996
timestamp: 2026-04-10T14:15:00Z
---

## Root Cause
Unchecked logging expansion in local table database.

## Remediation
Truncate log tables

## Outcome
Resolved. Disk usage decreased to 80%.

## Duration
15 minutes

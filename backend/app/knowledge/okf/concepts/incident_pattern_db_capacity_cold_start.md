---
type: incident_pattern
id: pattern.db_capacity.cold_start
title: DB Capacity Critical Pattern (Cold Start)
environment: 
alert_key: db_capacity_critical
target_service: 
action_type: 
reversibility: 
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
doc_signature: ac2730415c596ab32f012d04aacd9b4f7c3dd1cc56132291037700dfd682ed62
target_service_type: database
---

## Signal Pattern
- Disk usage >= 95 percent on primary production database.
- Elevated write pressure and retention growth indicators.

## Recommended Diagnosis Path
1. Check write volume trend for last 60 minutes.
2. Check active transactions and lock pressure.
3. Check growth in retention/log tables.

## Preferred Remediation Class
- Use reversible archive + scale actions first.
- Require consent for medium/high risk execution.

## Forbidden Remediation Class
- Direct table drops on primary in production.

## Success Criteria
- Disk usage reduced below 75 percent.
- Error rate and write latency remain within SLO window.

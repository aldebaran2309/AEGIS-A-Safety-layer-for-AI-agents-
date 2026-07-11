
# AEGIS for SaaS & PaaS customers

AEGIS's **core is unchanged**: it is the agent security & governance fabric
(PEP → `PERMIT` / `DENY` / `CONSENT_NEEDED`, JIT one-time execution tokens, the
TEE Confidential Compute Sandbox, and the immutable audit trail). This document
describes the thin **multi-tenant control plane** that lets one AEGIS deployment
serve many customers two ways:

- **SaaS** — humans log in; each session's JWT carries a `tenant_id` + `plan`,
  and every request is scoped to that tenant.
- **PaaS** — developers call the API from their own agents/services using a
  per-tenant **API key**.

Both consume the *same* governance engine. Nothing about AEGIS's decisions
changes; only *who is asking* and *which tenant they are* is now first-class.

## Tenancy model

| Concept | What it is |
|---------|-----------|
| **Tenant** | A customer boundary: `tenant_id`, `name`, `plan`, `status`. The `default` tenant preserves existing single-tenant behavior. |
| **Plan** | `free` / `pro` / `enterprise` → entitlements (max active TEE sessions, actions/month, allowed connectors, live execution). Exposed today; quota enforcement is a hook. |
| **Principal** | The verified caller: `sub`, `role`, `tenant_id`, `plan`, `auth_method` (`jwt` \| `api_key` \| `dev`). |

### Two front doors, one identity contract

- **JWT (SaaS/human):** `tenant_id` and `plan` are signed into the token at
  login. Endpoints are unchanged — `get_current_principal` / `require_role`.
- **API key (PaaS/machine):** send `X-API-Key: aegis_sk_…` (or as the bearer).
  It resolves to a tenant-scoped principal. Keys are shown **once** at mint time
  and stored only as SHA-256 hashes.

### Isolation guarantees (verified)

- **Confidential sandbox** sessions are keyed by `(tenant_id, sub)` — one tenant
  cannot read another tenant's TEE receipt (cross-tenant read → `404`).
- **Anti-spoof:** the `tenant_id` used for governance is taken from the verified
  caller, **never** from the request body. A tenant that puts a different
  `tenant_id` in an intent payload is transparently rebound to its own tenant
  (the audit records the real tenant).

## Control-plane API

Admin role (default `CAB_or_SRE_Lead`, via `AEGIS_CONTROL_PLANE_ADMIN_ROLE`):

| Method | Path | Purpose |
|--------|------|---------|
| `GET`  | `/api/control/whoami` | Caller identity, tenant, plan, entitlements. |
| `GET`  | `/api/control/plans` | Plan → entitlement map. |
| `GET`  | `/api/control/tenants` | List tenants (admin). |
| `POST` | `/api/control/tenants` | Provision a tenant `{tenant_id,name,plan}` (admin). |
| `GET`  | `/api/control/tenants/{id}/api-keys` | List a tenant's keys (hashes only). |
| `POST` | `/api/control/tenants/{id}/api-keys` | Mint a PaaS key `{role,sub}` — returns plaintext once. |

## Onboarding flows

### SaaS (human)
1. Provision the tenant: `POST /api/control/tenants {"tenant_id":"acme","plan":"pro"}`.
2. User logs in (dev-login today; OIDC/SSO in production) → JWT scoped to `acme`.
3. They use the dashboard; the header shows `Tenant: acme · pro`.

### PaaS (developer)
```bash
# 1) mint a key for the tenant (admin)
curl -X POST $API/api/control/tenants/acme/api-keys \
  -H "Authorization: Bearer $ADMIN_JWT" -H "Content-Type: application/json" \
  -d '{"role":"service","sub":"acme-bot"}'
# -> { "api_key": "aegis_sk_...", ... }   (store it; shown once)

# 2) the developer's agent governs an action through AEGIS with just the key
curl -X POST $API/api/security-agent/intents/evaluate \
  -H "X-API-Key: aegis_sk_..." -H "Content-Type: application/json" \
  -d '{ "incident_id":"INC-1","action_id":"a1","action_name":"scale db",
        "action_type":"scale","commands":["kubectl scale deploy/db --replicas=3"],
        "environment":"staging","target_service":"db","reversibility":"reversible",
        "provider":"kubernetes" }'
# -> { "decision": "PERMIT" | "DENY" | "CONSENT_NEEDED", ... }  scoped to acme
```

## Configuration

```
AEGIS_DEFAULT_PLAN=free
AEGIS_CONTROL_PLANE_ADMIN_ROLE=CAB_or_SRE_Lead
AEGIS_TENANTS=[{"tenant_id":"acme","name":"Acme Corp","plan":"pro"}]
AEGIS_API_KEYS=[{"key":"aegis_sk_...","tenant_id":"acme","role":"service","sub":"acme-bot"}]
```

## Persistence

Tenants and API keys are stored durably in the SQLite `state_store`
(`tenants` and `api_keys` tables) and survive restarts. Env-seeded tenants/keys
(`AEGIS_TENANTS`, `AEGIS_API_KEYS`) are applied idempotently on boot without
clobbering runtime changes. API keys are stored **only** as SHA-256 hashes; the
plaintext is returned once at mint time and never persisted.

## What is intentionally still a seam (next increments)

- **Real identity:** swap dev-login for OIDC/SSO (per-tenant IdP) — the
  `Principal` contract stays identical.
- **Quota/billing enforcement:** entitlements are exposed; wire the per-tenant
  content-free audit stream (`TEE_CONFIDENTIAL_COMPUTE`, governance verdicts) to
  metering/limits.
- **Per-tenant knowledge & audit partitioning:** give each tenant its own OKF
  bundle dir and audit segment.

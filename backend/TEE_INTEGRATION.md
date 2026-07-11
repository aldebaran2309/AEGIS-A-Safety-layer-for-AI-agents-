# AEGIS TEE Integration Guide

This document describes the production interfaces implemented in AEGIS for confidential execution.

## 1) Attestation Evidence Contract

Set `AEGIS_TEE_ATTESTATION_DOC` to a JSON object or file path containing:

```json
{
  "provider": "nitro-enclaves",
  "signer": "security-build-signer",
  "claims": {
    "measurement": "sha256:...",
    "nonce": "challenge-from-aegis",
    "issued_at": "2026-07-06T09:20:00Z"
  },
  "signature_b64": "<base64url signature over canonical claims json>",
  "cert_chain_pem": [
    "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----",
    "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----"
  ]
}
```

Provider values supported:
- `nitro-enclaves`
- `sev-snp`
- `tdx`
- `azure-confidential`
- `gcp-confidential`

## 2) Nonce Freshness

Use challenge endpoint:
- `GET /api/security-agent/tee/challenge`

Include returned nonce in attestation claims. If `AEGIS_TEE_CHALLENGE_REQUIRED=true`, reused/expired nonce is denied.

## 3) KMS/HSM Key Release (Policy Bound)

When `AEGIS_TEE_KEY_RELEASE_PROVIDER != local_env`, AEGIS posts to `AEGIS_TEE_KEY_BROKER_URL`:

```json
{
  "audience": "aegis-tee-key-release",
  "resource_uri": "kms://...",
  "provider": "aws_kms",
  "attestation": {
    "provider": "nitro-enclaves",
    "measurement": "sha256:...",
    "attestation_sha256": "...",
    "nonce": "...",
    "signer": "..."
  }
}
```

Expected broker response:

```json
{
  "key_id": "aegis-tee-k1",
  "key_b64": "<base64url-encoded 32 byte key>"
}
```

## 4) Provenance/SBOM

Configure:
- `AEGIS_TEE_SBOM_PATH`
- `AEGIS_TEE_PROVENANCE_PATH`
- `AEGIS_TEE_IMAGE_DIGEST`
- `AEGIS_TEE_IMAGE_ALLOWED_DIGESTS`
- Optional provenance signature:
  - `AEGIS_TEE_PROVENANCE_PUBLIC_KEY_PEM`
  - `AEGIS_TEE_PROVENANCE_SIGNATURE_B64`

## 5) Side-Channel Hardening Profile

Set `AEGIS_TEE_HARDENING_PROFILE_PATH` JSON:

```json
{
  "checked_at": "2026-07-06T09:00:00Z",
  "controls": {
    "kernel_patched": true,
    "cpu_microcode_current": true,
    "smt_disabled": true,
    "speculative_mitigations_enabled": true,
    "perf_counters_restricted": true,
    "debug_interfaces_disabled": true
  }
}
```

## 6) Drift Detection

AEGIS stores first verified measurement as baseline per provider.  
If measurement changes and `AEGIS_TEE_ALLOW_MEASUREMENT_ROTATION=false`, execution is denied.

CAB can acknowledge a rotated baseline:
- `POST /api/security-agent/tee/baseline/ack`

## 7) Confidential Compute Sandbox (interactive TEE interface)

The confidential virtual interface where prompts/searches/computations run
fully inside the boundary — no external LLM/cloud, no content in logs. See
[`SECURITY_SIMPLE.md`](./SECURITY_SIMPLE.md) for the plain-English model.

Endpoints (role: `service` or `CAB_or_SRE_Lead`):
- `POST /api/security-agent/tee/session/compute` — run `prompt` | `search` | `compute` | `open`
- `GET  /api/security-agent/tee/session/{id}/receipt` — content-free proof receipt
- `GET  /api/security-agent/tee/session/stats` — active ephemeral sessions
- `POST /api/security-agent/tee/session/purge` — wipe caller's in-memory sessions
- `GET  /api/security-agent/tee/open/status` — open-mode / Sealed Relay capability
- `GET  /api/security-agent/security/explain` —
 six-gate plain-English security model

Guarantees: forced-local engine (never remote), `strict` loopback-only egress
(holds even in dev), ephemeral in-memory session store (15-min TTL, never on
disk), and audit records that carry only one-way SHA-256 hashes of the text.

## 8) Sealed Relay (external LLM answers, zero sensitive data on the wire)

Open mode can use the OpenAI/Gemini API key to answer ANY prompt while the
provider can never receive or store the sensitive data:

1. The prompt is pseudonymized inside the boundary — every sensitive value
   (emails, phones, cards, SSNs, Aadhaar/PAN/GSTIN, keys, JWTs, secrets k=v,
   ARNs, UUIDs, MACs, IPs, internal hosts, `AEGIS_TEE_SENSITIVE_TERMS`) becomes
   a stable token like `[EMAIL_1]`. The token→value vault never leaves.
2. The EXACT outbound wire (URL + body) is DLP-scanned (`app/shared/egress_dlp.py`).
   Residuals are re-vaulted and the wire rebuilt; a wire that cannot be proven
   clean is NEVER sent — the prompt is answered by the local engine instead.
3. Egress stays pinned to the one provider host; the Gemini key travels in the
   `x-goog-api-key` header, never the URL.
4. The provider's placeholder answer is re-hydrated locally (lossless for the
   user), and the audit record stores only hashes + the DLP verdict.

Config (see `.env.example`): `AEGIS_TEE_SEALED_RELAY` (default true),
`AEGIS_TEE_WIRE_DLP` (default true), `AEGIS_TEE_WIRE_DLP_MAX_PASSES`,
`AEGIS_TEE_SENSITIVE_TERMS`, `AEGIS_TEE_INTERNAL_DOMAINS`,
`AEGIS_TEE_RELAY_CONSENT_ON_SENSITIVE`. Raw-egress locks
(`AEGIS_TEE_NO_EXTERNAL_DATA_EGRESS`, `AEGIS_TEE_OPEN_ALLOW_EXTERNAL=false`)
stay engaged; attestation gates (`AEGIS_TEE_OPEN_REQUIRE_ATTESTATION`) still
fail closed.

Offline verification suite (mocks the provider, proves the wire is clean):

```
cd backend && python -m app.tests.test_sealed_relay
```


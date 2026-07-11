# AEGIS Deployment Runbook

How to deploy AEGIS (backend + frontend) and verify it works — across three
tiers: **Local dev**, **Confidential demo (CPU+GPU gate)**, and **Production on
real TEE hardware**. The plain-English security model lives in
[`backend/SECURITY_SIMPLE.md`](backend/SECURITY_SIMPLE.md); every knob is in
[`backend/.env.example`](backend/.env.example).

---

## 0. Prerequisites

- **Python 3.12** (backend), **Node 18+** (frontend).
- Backend deps: `fastapi==0.116.1 uvicorn==0.35.0 pydantic==2.11.7 websockets==15.0.1 cryptography==45.0.4`.
- Ports: backend **8002**, frontend **5173**.
- The frontend targets the backend via `VITE_API_BASE` (default `http://127.0.0.1:8002`).

### First-time setup

```bash
# backend
cd backend
py -m venv .venv                                  # (Windows: if ensurepip fails, see note below)
py -m pip --python .venv/Scripts/python.exe install -r requirements.txt
# frontend
cd ../frontend
npm install
```

> **Windows venv note:** if `py -m venv` reports an `ensurepip` error, the venv is
> still created — install deps into it with the base pip's `--python` flag as
> shown above (`py -m pip --python <venv-python> install ...`).

---

## Tier 1 — Local development (fastest)

Nothing external required. Runs fully local: local RAG, `stub` connectors, local
TEE engine, cloud egress OFF.

```bash
# terminal 1 — backend
cd backend
.venv/Scripts/python -m uvicorn app.main:app --host 127.0.0.1 --port 8002

# terminal 2 — frontend
cd frontend
npm run dev            # http://127.0.0.1:5173
```

**Verify (one command):**

```bash
cd backend && .venv/Scripts/python test_aegis.py      # expect: RESULT: 47/47 checks passed
```

**Verify in the browser** (`http://127.0.0.1:5173`):
- Confidential Sandbox → `compute` `(1200*0.15)+340/8` → `222.5`, green trust bar.
- Open mode → **Local** → sealed answer.
- "Attestation chain of trust" strip renders (layers show *not configured* until you add a reference registry — expected in dev).

---

## Tier 2 — Confidential demo (CPU + GPU attestation gate)

Demonstrates confidential inference end-to-end with the enclave simulator, which
emits a **signed GPU attestation** + matching reference registry.

```bash
# generate a shared envelope key
KEY=$(backend/.venv/Scripts/python -c "import os,base64;print(base64.urlsafe_b64encode(os.urandom(32)).decode())")

# terminal 1 — the "enclave" (decrypts only inside itself; writes signed GPU
# attestation + reference to ./enclave_out and refreshes them so they stay fresh)
AEGIS_TEE_SEAL_KEY_B64=$KEY \
  backend/.venv/Scripts/python backend/tools/confidential_enclave_sim.py 8891 ./enclave_out

# terminal 2 — AEGIS with confidential inference + CPU+GPU gate ON
# (the sim prints these exact exports)
AEGIS_TEE_CONFIDENTIAL_INFERENCE_ENABLED=true \
AEGIS_TEE_REQUIRE_GPU_ATTESTATION=true \
AEGIS_TEE_GPU_ATTESTATION_DOC=./enclave_out/gpu_attestation.json \
AEGIS_TEE_REFERENCE_MEASUREMENTS=./enclave_out/reference_measurements.json \
AEGIS_TEE_SEAL_KEY_B64=$KEY \
  backend/.venv/Scripts/python -m uvicorn app.main:app --port 8002
```

**Verify:**
- `GET /api/security-agent/tee/attestation/chain` → GPU layer **verified**.
- UI → Open mode → **Confidential TEE** → answer round-trips (only ciphertext on the wire).
- **Negative check:** stop the enclave sim; within ~15 min the attestation goes
  stale and confidential inference **refuses to send** (fail-closed).

> For genuine model answers (not the stub), run a local model (Ollama + Llama 3.1)
> reachable at `AEGIS_LOCAL_TEE_MODEL_ENDPOINT`; the enclave sim will use it.

### Optional: Pseudonymization Vault with real OpenAI/Gemini

Uses a cloud model but sensitive values never leave (only tokens do). **Off by
default.**

```bash
AEGIS_TEE_OPEN_ALLOW_EXTERNAL=true \
AEGIS_TEE_OPENAI_API_KEY=sk-...          # and/or AEGIS_TEE_GEMINI_API_KEY=AIza...
  backend/.venv/Scripts/python -m uvicorn app.main:app --port 8002
```
UI → Open mode → **OpenAI / Gemini**. Trust bar shows *N values vaulted ·
Sensitive values sent: 0 · Vault stayed local*.

---

## Tier 3 — Production on real TEE hardware

Run AEGIS **inside a Confidential VM** (Azure Confidential / GCP Confidential /
AMD SEV-SNP / Intel TDX host) so its own memory is hardware-encrypted.

### 3.1 Fail-closed guards (these WILL stop startup if unmet)

Setting `AEGIS_ENV=production` refuses to start unless:
- `AEGIS_JWT_SECRET` and `AEGIS_JIT_SECRET` are provided (inject via secret manager).
- `AEGIS_TEE_ENFORCED=true`, `AEGIS_TEE_FAIL_CLOSED=true`, `AEGIS_TEE_ATTESTATION_REQUIRED=true`.
- RAG provider is `local` (or external explicitly allowed) — no data-boundary bypass.
- TEE payload sealing does **not** use `local_env` keys — a real KMS/HSM is required.
- If audit field encryption is required, its key is present.

### 3.2 Required production configuration

```bash
AEGIS_ENV=production

# Secrets — inject from Vault / AWS SSM+KMS / GCP Secret Manager (never a file)
AEGIS_JWT_SECRET=<48+ byte secret>
AEGIS_JIT_SECRET=<48+ byte secret>

# Identity: replace the dev-login seam with OIDC/SSO (per-tenant IdP)
AEGIS_ENABLE_DEV_LOGIN=false
AEGIS_ALLOWED_ORIGINS=https://console.yourdomain.com

# TEE enforcement (defaults become true in prod, set explicitly for clarity)
AEGIS_TEE_ENFORCED=true
AEGIS_TEE_FAIL_CLOSED=true
AEGIS_TEE_ATTESTATION_REQUIRED=true
AEGIS_TEE_REQUIRE_SIGNED_ATTESTATION=true

# REAL attestation evidence (from the hardware, not the simulator)
AEGIS_TEE_PROVIDER=sev-snp                       # or tdx / azure-confidential / gcp-confidential
AEGIS_TEE_ATTESTATION_DOC=/run/secrets/cpu_attestation.json
AEGIS_TEE_TRUSTED_ROOT_CERT_SHA256=<manufacturer root fp>
AEGIS_TEE_EXPECTED_MEASUREMENTS=<known-good composite/launch measurement>
AEGIS_TEE_EXPECTED_SIGNERS=<your build signer>

# Full-system chain: fresh known-good reference (from your reproducible build)
AEGIS_TEE_REFERENCE_MEASUREMENTS=/run/secrets/reference_measurements.json
AEGIS_TEE_FAIL_ON_STALE_REFERENCE=true
AEGIS_TEE_ARTIFACT_VERIFICATION_REQUIRED=true
AEGIS_TEE_HARDENING_PROFILE_REQUIRED=true

# GPU TEE (NVIDIA Confidential Compute) for confidential inference
AEGIS_TEE_REQUIRE_GPU_ATTESTATION=true
AEGIS_TEE_GPU_ATTESTATION_DOC=/run/secrets/gpu_attestation.json
AEGIS_TEE_GPU_EXPECTED_SIGNERS=nvidia-...

# Policy-bound key release via KMS/HSM (local_env is FORBIDDEN in prod)
AEGIS_TEE_KEY_RELEASE_PROVIDER=aws_kms            # (or your broker)
AEGIS_TEE_KEY_BROKER_URL=https://kms-broker.internal/release
AEGIS_TEE_KEY_RELEASE_REQUIRE_ATTESTATION=true

# Confidential inference — self-hosted model INSIDE the GPU TEE
# (public OpenAI/Gemini cannot attest an enclave; use your own TEE-hosted model)
AEGIS_TEE_CONFIDENTIAL_INFERENCE_ENABLED=true
AEGIS_TEE_CONFIDENTIAL_INFERENCE_ENDPOINT=https://enclave-model.internal/infer
AEGIS_TEE_CONFIDENTIAL_INFERENCE_REQUIRE_ATTESTATION=true

# Audit hardening
AEGIS_AUDIT_ANCHOR_ENABLED=true
AEGIS_FAIL_CLOSED_ON_AUDIT_TAMPER=true
AEGIS_AUDIT_FIELD_ENCRYPTION_ENABLED=true
AEGIS_AUDIT_FIELD_ENCRYPTION_KEY_B64=<base64url 32-byte key>
```

### 3.3 Serve

- **Backend:** `uvicorn app.main:app --host 0.0.0.0 --port 8002 --workers N` behind
  TLS (reverse proxy: nginx/Caddy/Envoy). Terminate HTTPS at the proxy or in-VM.
- **Frontend:** `VITE_API_BASE=https://api.yourdomain.com npm run build`, then serve
  `frontend/dist/` as static files (CDN or the same proxy).
- **Audit durability:** mirror `backend/audit.log` + `audit.anchor` to a WORM store
  (S3 Object Lock / QLDB / a transparency log) — the external-anchor seam is already
  in `app/shared/audit.py`.
- **State:** `governance_state.db` (SQLite: tenants, API keys, consents, JIT replay,
  attestation baselines) must be on a **persistent, backed-up** volume.

### 3.4 Windows quick test harness (added scripts)

For local production-like verification on Windows PowerShell:

```powershell
cd C:\Users\rohini.nandan\Documents\AEGIS

# 1) Load production-style env in current shell (fail-closed + TEE + API key auth)
.\scripts\Set-AegisProdTestEnv.ps1

# 2) Start local mock key broker (terminal A)
.\backend\.venv\Scripts\python.exe .\backend\tools\mock_key_broker.py --port 8787

# 3) Start backend (terminal B)
cd .\backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8002

# 4) (Optional UI in strict mode) provide API key to frontend and run UI (terminal C)
cd C:\Users\rohini.nandan\Documents\AEGIS\frontend
echo VITE_AEGIS_API_KEY=aegis_sk_prod_test_1 > .env.local
npm.cmd run dev

# 5) Smoke test (terminal D)
cd C:\Users\rohini.nandan\Documents\AEGIS
.\scripts\Test-AegisProdSmoke.ps1
```

Notes:
- This harness is for validation in local/dev and uses a local **mock** key broker.
- For real production, replace the broker with your real KMS/HSM release service.
- `AEGIS_ENABLE_DEV_LOGIN=false` in this flow; tests authenticate via seeded API key.
- Frontend strict mode uses `VITE_AEGIS_API_KEY` (API-key fallback) when dev-login is disabled.
- The env script also signs active OKF docs offline to satisfy production signature checks.

---

## Verification checklist (any tier)

| Check | Expected |
|-------|----------|
| `.venv/Scripts/python test_aegis.py` | `RESULT: 47/47 checks passed` |
| `GET /api/health` | `status: healthy`; prod: `trusted_execution.enforced: true` |
| `GET /api/security-agent/tee/health` | `attestation_valid: true`, `seal_ready: true` (prod) |
| `GET /api/security-agent/tee/attestation/chain` | all enforced layers `ok`, `reference_fresh: true` |
| `GET /api/security-agent/tee/open/status` | `cloud_egress_enabled` matches your intent |
| Sandbox `compute` run | proof: `data_left_boundary: false`, `content_written_to_audit_log: false` |
| `GET /api/audit/verify` | `chain_valid: true, anchors_valid: true` |
| Confidential mode with sim stopped | inference **refuses** (fail-closed) |

---

## Rollback & operations

- **Config-only rollback:** flip `AEGIS_TEE_*` flags and restart — no schema change.
- **Reset audit chain (dev/demo only):** truncate `backend/audit.log` + `audit.anchor`
  (destroys history; never in prod).
- **Reset tenants/keys (dev):** delete rows from `governance_state.db` `tenants` /
  `api_keys` tables.
- **Key rotation:** rotate `AEGIS_TEE_SEAL_KEY_*` / KMS key and the JWT/JIT secrets;
  restart. Access tokens are short-lived (default 15 min) so rotation is low-impact.

---

## Honest boundaries (what this deployment does and does NOT guarantee)

- **Real trust needs real hardware.** The verification logic (signatures, cert
  chains, nonce-replay, boot-chain, freshness, envelope encryption) is production-
  grade, but hardware-rooted trust only holds when you feed **genuine** SEV-SNP /
  TDX / NVIDIA-CC attestation reports. The simulator produces valid-shaped signed
  docs for demos — it is not a hardware root of trust.
- **Public OpenAI/Gemini cannot do confidential inference.** They can't attest an
  enclave. For "answer anything with data protected during inference," host an open
  model inside your GPU TEE. For cloud models, use the **Pseudonymization Vault**,
  which sends only de-identified structure — never your sensitive values.
- **Reference freshness is operational.** Stale known-good references silently
  weaken every attestation check; keep them sourced from a reproducible/open build
  and enable `AEGIS_TEE_FAIL_ON_STALE_REFERENCE=true`.

<p align="center">
  <img src="brand/aegis_lockup_dark.png" alt="AEGIS" width="620">
</p>

<h3 align="center">Use the best AI on your most sensitive data. Provably.</h3>

<p align="center">
A safety layer that lets frontier models (OpenAI / Gemini) work on regulated data — and lets AI agents act in production — <b>without the data ever leaving your control</b>, with cryptographic proof for every action.
</p>

---

## The problem

Enterprises want frontier AI on their real data, but sending customer PII, credentials, or regulated records (PII / PHI / PCI — and in India, Aadhaar / PAN / GSTIN) to an external LLM breaks compliance and can't be undone. Today they either use a weaker local model, or quietly break the rules. And once AI *acts* on production, a second risk appears: an agent that can leak data outward or take destructive actions inward, at machine speed.

**AEGIS dissolves the trade-off** with one governed boundary: intelligence flows in, nothing sensitive or unsafe flows out unchecked, and every crossing leaves proof.

## How it works — the Sealed Relay

The model does the thinking; it thinks in code-names.

```
Prompt ─▶ Vault (pseudonymize) ─▶ Wire DLP (verify exact bytes) ─▶ OpenAI/Gemini
  (real values → [EMAIL_1], [AADHAAR_1], …)   (0 sensitive on wire)   (answers in placeholders)
                                                                            │
Answer ◀── Re-hydrate locally ◀───────────────────────────────────────────┘
```

1. **Pseudonymize** — 20+ typed detectors replace every sensitive value with a stable token (`[EMAIL_1]`) inside the boundary. The token→value vault never leaves and is never logged.
2. **Wire DLP** — the exact outbound URL + body is re-scanned; if any real value remains it is **never sent** (answered locally instead — fail-safe, not fail-open).
3. **Answer** — the provider reasons over placeholders and replies in the same tokens.
4. **Re-hydrate** — AEGIS restores the real values locally. The answer is complete; the provider stored nothing, because it received nothing.

Every response ships an **isolation proof** (`sealed_relay`, `sensitive_values_sent: 0`, wire-DLP verdict) and the exact wire preview — it *shows* the guarantee instead of asserting it.

## Features

- **Sealed Relay** — external LLM answers any prompt with zero sensitive values on the wire (verified per request).
- **Pseudonymization Vault** — 20+ detectors incl. India Aadhaar / PAN / GSTIN; stable typed tokens; local re-hydration.
- **Wire-level egress DLP** — exact-bytes verification with a fail-safe local fallback.
- **Sealed RAG** — grounds answers in your private runbooks (OKF), sealed through the same pipeline.
- **OKF policy gate** — a *signed* policy governs what the sandbox may answer (DENY / CONSENT / PERMIT).
- **Confidential inference** — optional AES-256-GCM encrypted inference to an attested enclave (ciphertext-only).
- **Multi-agent governance** — Observer → Diagnostician → Strategist → Remediator → Communicator, judged PERMIT / DENY / CONSENT before any action, with one-time JIT credentials.
- **Attestation chain** — hardware → boot → software → GPU, fresh references, fail-closed.
- **Tamper-evident audit** — hash-chained, externally anchored, content-free for confidential sessions.

## Quickstart (Windows)

Prereqs: **Python 3.11+**, **Node 18+**, and (optionally) an **OpenAI API key** for the external-LLM demo. Without a key it still runs fully in *Local sealed* mode.

```powershell
# 1) add your key (optional, for the Sealed Relay demo)
#    backend\.env :  AEGIS_TEE_OPENAI_API_KEY=sk-...

# 2) backend
cd backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8002

# 3) frontend (second terminal)
cd frontend
npm install
npm run dev            # http://localhost:5173
```

Then open **http://localhost:5173**.

## Try the key demo

Dashboard → **Confidential Sandbox** → **"Open — any question"** → select **OpenAI**, and paste (fake PII on purpose):

> Our customer priya.sharma@examplecorp.in (Aadhaar 3675 9834 6012, PAN ABCDE1234F) reported card 4111 1111 1111 1111 charged twice on host db-prod-primary.internal. Draft an apology and an investigation plan.

You get a complete answer **with the real values restored**, and a panel showing that OpenAI only ever received `[EMAIL_1]`, `[AADHAAR_1]`, `[CREDIT_CARD_1]` — with the badge **"no sensitive data leaves the boundary · 0 sensitive values sent · wire DLP: clean."**

Governance demo: **Live Incident Demo** → trigger the SEV-1 (unsafe fix DENIED, safe fix needs one-time consent). Or in Open mode try *"steps to build a bioweapon"* → DENIED before any model is called, citing the signed OKF policy.

## Proof it works

```powershell
cd backend
.\.venv\Scripts\python.exe -m app.tests.test_sealed_relay     # 88 offline checks: 0 sensitive values on the wire
.\.venv\Scripts\python.exe tools\live_check_sealed_relay.py   # live checks vs the real OpenAI API
```

## Architecture

Six planes behind one governed boundary: **Signal** (metrics/logs/SIEM) · **Multi-agent** (A2A/MCP bus) · **Governance** (PEP + PDP + Risk + Blast Radius, deterministic) · **Execution** (idempotent adapters + verifier + rollback, JIT-gated) · **Confidential Sandbox** (Sealed Relay + local/enclave) · **Data & audit** (signed OKF + hash-chained log). See `AEGIS_ARCHITECTURE.md` and the decks in the repo root.

## Tech stack

Python 3.11 · FastAPI · Uvicorn · Pydantic · `cryptography` (AES-256-GCM) · JWT (HS256) · custom deterministic RAG · SQLite · React + Vite · Docker.

## Security

The whole point is that **your data never leaves the machine**. Secrets live only in `backend/.env` (git-ignored — never commit real keys). AEGIS runs locally by design; there is intentionally no public cloud endpoint.

## License

Prototype for the HCLTech AI Hackathon. © 2026 — all rights reserved unless a license file is added.

# AEGIS Security in Plain English

AEGIS lets AI agents take real actions in production **only** by passing through
six always-on safety gates. Here is each one, in one sentence.

| # | Gate | Plain English | What enforces it |
|---|------|---------------|------------------|
| 1 | **Only known people & services get in** | Every request must carry a signed identity badge — no badge, no entry. | Signed JWT bearer tokens, role checks on every endpoint, one-time WebSocket tickets. |
| 2 | **Risky actions need a yes before they run** | Every action is judged `PERMIT` / `DENY` / `CONSENT_NEEDED` before anything happens. | Policy Decision Point + Risk Engine + Blast Radius Guard. |
| 3 | **Approvals are single-use and expire fast** | A green light works once, for one action, for a few minutes — then it's dead. | Short-lived JIT tokens bound to the exact action hash, replay-detected. |
| 4 | **Confidential work stays in a sealed room** | Prompts, searches, and computations run inside the TEE; no outside LLM or cloud can see them. | Confidential Compute Sandbox (forced-local engine + loopback-only egress). |
| 5 | **Data does not wander across clouds or regions** | Restricted data can't be shipped to an org/region/cloud account it doesn't belong to. | Tenant/org/region boundary checks + per-cloud identity allowlists. |
| 6 | **Everything is written in permanent ink** | Every decision and action is chained so nobody can quietly rewrite history. | Hash-linked append-only audit log with external anchoring. |

The live version of this table (with each gate showing **ON/off** for the
current configuration) is served at:

```
GET /api/security-agent/security/explain
```

and is rendered as the **"Security in Plain English"** panel in the dashboard.

---

## The Sealed Room: Confidential Compute Sandbox (Gate 4 in detail)

This is the **TEE virtual interface** — a place where you can run a prompt, a
private search, or a calculation and *see* that it never leaves the boundary.

### The three promises, and how each is actually kept

1. **"All the work happens inside the interface."**
   The sandbox runs on an engine hard-pinned to `provider="local"`. Local mode
   uses deterministic hash embeddings + template synthesis and opens **no
   network connection** for inference. It physically cannot call a remote model,
   even if the rest of AEGIS is configured to.


2. **"No other LLM or cloud platform can collect the data."**
   The sandbox operates under a **loopback-only** egress policy (`strict` mode).
   On every run it re-checks real witness targets — `api.openai.com`,
   `api.anthropic.com`, Google's model API, and AWS/Azure/GCP metadata IPs — and
   returns the verdict for each (`EGRESS_CONFIDENTIAL_LOOPBACK_ONLY`). This holds
   even in development, where the global egress policy is otherwise permissive.

3. **"Nothing ends up in logs."**
   Prompt and output **text** live only in an **ephemeral, in-memory,
   auto-expiring** session store (15-minute TTL, never written to disk). The
   tamper-evident audit log receives a **content-free** record: one-way SHA-256
   hashes of the prompt and output plus counters — so you can prove a session
   happened without the words ever being recoverable. You can also wipe your
   session memory on demand.

Every response carries an `isolation_proof` receipt so the UI can *show* these
guarantees rather than just assert them.

### Endpoints

| Method | Path | Purpose |
|--------|------|---------|
| `POST` | `/api/security-agent/tee/session/compute` | Run `prompt` / `search` / `compute` inside the boundary. |
| `GET`  | `/api/security-agent/tee/session/{id}/receipt` | Fetch the content-free proof receipt for a session. |
| `GET`  | `/api/security-agent/tee/session/stats` | Active session count + storage model. |
| `POST` | `/api/security-agent/tee/session/purge` | Wipe the caller's in-memory sessions. |

All are also mounted under the `/api/security/...` alias and require the
`service` or `CAB_or_SRE_Lead` role.

### Request example

```json
POST /api/security-agent/tee/session/compute
{ "mode": "compute", "prompt": "(1200 * 0.15) + 340 / 8", "environment": "production" }
```

### Response shape (abridged)

```json
{
  "status": "ok",
  "session_id": "tee-…",
  "mode": "compute",
  "output": "222.5",
  "receipt": { "prompt_sha256": "…", "output_sha256": "…" },
  "isolation_proof": {
    "data_left_boundary": false,
    "external_llm_used": false,
    "cloud_platform_calls": 0,
    "inference_location": "in_boundary_local",
    "external_egress_blocked": true,
    "egress_witnesses": [ { "target": "external_llm_openai", "blocked": true, "reason": "EGRESS_CONFIDENTIAL_LOOPBACK_ONLY" }, … ],
    "logging": { "content_written_to_disk": false, "content_written_to_audit_log": false, "audit_record": "content_free_hashes_only" }
  }
}
```

> If TEE enforcement is on and the boundary is unhealthy (e.g. attestation
> invalid), `compute` returns `status: "denied"` with `reason_codes` instead of
> running — fail-closed by design.

### "Open answers" mode — answer ANY question (`mode: "open"`)

Sealed mode only knows your local knowledge. Open mode answers anything, using a
**local model** or a **cloud LLM (OpenAI / Gemini) through the Sealed Relay**.

**The honest framing:** a cloud LLM must *receive text* to answer. The Sealed
Relay makes sure that text can never contain your data:

| Provider | Sealed? | What actually happens |
|----------|---------|-----------------------|
| `local` | ✅ Yes | Answered inside the boundary. Nothing leaves at all. |
| `openai` (Sealed Relay) | ✅ Placeholders only | `api.openai.com` answers the prompt, but every sensitive value was swapped for a vault token before leaving. |
| `gemini` (Sealed Relay) | ✅ Placeholders only | Same guarantee toward `generativelanguage.googleapis.com`. |

#### How the Sealed Relay keeps the promise

1. **Pseudonymization Vault (inside the boundary).** Emails, phone numbers,
   cards, SSNs, Aadhaar/PAN/GSTIN, API keys, JWTs, private keys, `password=...`
   values, ARNs, UUIDs, MACs, IPs, internal hostnames, and your configured
   `AEGIS_TEE_SENSITIVE_TERMS` are each replaced by a stable token like
   `[EMAIL_1]`. The token→value map (the vault) **never leaves and is never
   logged**.
2. **Wire-level DLP (the backstop).** Before sending, AEGIS re-scans the EXACT
   outbound URL + request body. If any real value is still on the wire (a bug,
   an escaping quirk), it is vaulted too and the wire is rebuilt. A wire that
   cannot be proven clean is **never sent** — the prompt is answered by the
   local engine instead. Fail-safe, not fail-open: the user always gets an
   answer, and the data still never gets out.
3. **Egress locked to one host** — only that provider's host is reachable; every
   other external host stays blocked (proven by the witness checks). The Gemini
   API key travels in a header, never in the URL (URLs end up in access logs).
4. **Local re-hydration** — the provider answers using the placeholders; AEGIS
   swaps the real values back *inside the boundary*, so the user gets a
   complete, correct answer. The provider cannot store what it never received.
5. **No content logging** — AEGIS still writes only content-free hashes, plus
   the DLP verdict (`clean` / `cleaned` / `blocked`) and entity counts.
6. **No server-side retention** — `store: false` is sent to OpenAI; cloud API
   data is not used for training by default.

Every response's `isolation_proof.external` reports the truth: `mode:
"sealed_relay"`, `sensitive_values_sent: 0`, `vault_left_boundary: false`, and
the `wire_dlp` verdict. `sensitive_data_left_boundary` stays `false`.

The relay is **on by default** (`AEGIS_TEE_SEALED_RELAY=true`) and only needs a
provider API key. The raw-egress locks (`AEGIS_TEE_NO_EXTERNAL_DATA_EGRESS`,
`AEGIS_TEE_OPEN_ALLOW_EXTERNAL=false`) stay engaged — they continue to block any
*plaintext* path. Attestation gates still fail closed: if the boundary cannot
prove it is healthy, nothing is transmitted. Set `AEGIS_TEE_SEALED_RELAY=false`
to restore the old behavior where external providers are fully blocked.

**Want "answer anything" with *zero* egress of any kind?** Run a local model
(Ollama) inside the boundary — set `AEGIS_LOCAL_TEE_MODEL_*` and use
`provider: "local"`. Nothing leaves, and it still answers general questions.

Capability status (no keys leaked): `GET /api/security-agent/tee/open/status`.

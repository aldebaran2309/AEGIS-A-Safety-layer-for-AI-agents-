# AEGIS — Feature Explainer & Demo Script

> **One-liner:** AEGIS is a safety layer between AI and your real systems: agents can
> investigate, propose, and answer — but nothing sensitive leaves, nothing risky runs,
> and everything is provable.

---

## 1. The problem (30 seconds)

Companies want two things that seem impossible together:

1. **Use the best AI models** (GPT, Gemini) — which live on someone else's cloud.
2. **Never let customer data, credentials, or infrastructure details reach that cloud.**

Every enterprise today picks one and loses the other. AEGIS delivers both at once —
and wraps the same discipline around AI *agents* that act on production systems.

---

## 2. The headline feature: the Sealed Relay (TEE data protection)

**The promise:** *"We use the external LLM's intelligence. It never receives our data."*

**How a prompt travels:**

| Step | Where | What happens |
|------|-------|--------------|
| 1. Vault | Inside the boundary | ~20 detectors find emails, Aadhaar, PAN, GSTIN, cards, phones, passwords, API keys, JWTs, private keys, ARNs, UUIDs, MACs, IPs, internal hostnames, custom codenames — each becomes a stable token like `[EMAIL_1]`. The token→value map (the **vault**) never leaves, is never logged. |
| 2. Wire DLP | Inside the boundary | The **exact outbound bytes** (URL + body) are re-scanned. Anything still sensitive is re-vaulted and the wire rebuilt. A wire that can't be proven clean is **never sent** — the local engine answers instead. Fail-safe, not fail-open. |
| 3. Pinned egress | The wire | Only the one provider host is reachable (`api.openai.com` *or* Gemini); every other external host is blocked and witness-checked live. `store: false` is sent; keys travel in headers, never URLs. |
| 4. Placeholder inference | Provider cloud | The model reasons in code names: *"The Aadhaar number is `[AADHAAR_1]`."* It cannot store or leak what it never received. |
| 5. Re-hydration | Inside the boundary | AEGIS swaps the real values back locally. The user gets a complete, correct answer. |
| 6. Proof | Response | Every answer carries an `isolation_proof`: `sealed_relay`, `sensitive_values_sent: 0`, DLP verdict, and the **exact wire preview** — the UI shows what left instead of asking anyone to trust a claim. |

**Key design points worth saying out loud:**

- *Stable tokens preserve reasoning* — the same value always maps to the same token, so
  the model still understands "these two mentions are the same person."
- *Non-sensitive content passes untouched* — amounts, dates, questions stay computable.
- *Two independent layers* — the vault seals the prompt; the wire DLP verifies the bytes.
  A bug in one cannot leak, because the other catches it.
- *Fail-safe, never fail-open* — if sealing fails, the user still gets an answer (local
  engine), and the data still never leaves.

**Verified:** 67 offline unit checks + an 18-check live suite against the real OpenAI
API (`tools/live_check_sealed_relay.py`) — zero sensitive values on the wire, answers
fully re-hydrated, receipts content-free.

---

## 3. Fully sealed options (when even placeholders must not leave)

- **Local sealed mode** — prompts, private search, and calculations answered entirely
  in-boundary from your own signed knowledge (OKF). Nothing leaves at all.
- **Local TEE model** — run Ollama inside the boundary: "answer anything" with zero egress.
- **Confidential inference** — envelope-encrypt the prompt with AES-256-GCM and send
  *only ciphertext* to a hardware-attested enclave you control; keys are released by a
  policy-bound broker **only** to a valid attestation. The model host never sees plaintext.

---

## 4. The attestation chain (is the environment itself genuine?)

AEGIS verifies a full chain of trust, each layer hashed against a fresh known-good reference:

**Hardware attestation → measured boot chain (firmware/bootloader/kernel/initramfs) →
software attestation (live app-binary hash) → GPU TEE → reference freshness.**

- Any code change breaks the software layer *by design* — that's tamper evidence.
  (In dev, AEGIS re-baselines automatically at startup; in production a human must
  acknowledge a new baseline.)
- Stale references are treated as untrusted — the classic silent weakness of TEE
  deployments, closed by a freshness window.
- Fail-closed: if attestation is required and invalid, nothing transmits, nothing executes.

---

## 5. The six always-on security gates (plain English)

1. **Only known people & services get in** — signed JWT identity on every request,
   role checks on every endpoint, one-time WebSocket tickets.
2. **Risky actions need a yes before they run** — every agent action is judged
   `PERMIT / DENY / CONSENT_NEEDED` by the Policy Decision Point + Risk Engine +
   Blast Radius Guard before anything executes.
3. **Approvals are single-use and expire fast** — short-lived JIT tokens bound to the
   exact action hash; replays are detected and rejected.
4. **Confidential work stays in a sealed room** — the sandbox above: sealed local modes,
   and external answers only through the Sealed Relay.
5. **Data does not wander across clouds or regions** — every intent passes tenant/org/
   region boundary checks plus per-cloud identity allowlists (AWS accounts/roles, Azure
   tenants/subscriptions, GCP orgs/projects, Salesforce orgs). Cross-org egress of
   restricted data (PII/PHI/PCI) is denied or escalated to consent.
6. **Everything is written in permanent ink** — a hash-linked, append-only audit log
   with external anchoring; the sandbox writes only content-free SHA-256 hashes, so you
   can prove a session happened without the words ever being recoverable.

The dashboard renders these live from `/api/security-agent/security/explain` — green
means *enforced right now with the current configuration*, not "planned."

---

## 6. The multi-agent incident response fabric

Five agents handle a production incident end-to-end — but every step passes the gates:

**Observer** detects and classifies the signal → **Diagnostician** finds the root cause
using RAG over your runbooks/CMDB/incident history → **Strategist** proposes 2–3 fixes
with risk metadata → **governance judges each one** (the unsafe fix gets DENIED with
reason codes; the sensitive fix pauses for one-time human consent) → **Remediator**
executes only the approved action with JIT credentials → verifier checks the outcome,
rollback stands by → **Communicator** posts the timeline; the audit chain seals it.

The demo story: *the AI proposed shutting down the identity provider — AEGIS said no,
suggested quarantine instead, a human approved it once, and every step is in the log.*

---

## 7. Live demo script (5 minutes)

1. **Open the dashboard** — point at the badge (Connected) and "6/6 gates enforced."
2. **Security & Audit tab** — show the attestation chain: hardware → boot → software →
   GPU, all verified, reference fresh.
3. **Confidential Sandbox → "Open — any question"** — paste the loaded prompt:
   > *Our customer priya.sharma@examplecorp.in (Aadhaar 3675 9834 6012, PAN ABCDE1234F,
   > phone +91 98765 43210) reported that her card 4111 1111 1111 1111 was charged twice.
   > The billing job runs on db-prod-primary.internal (10.20.30.44) and logs in with
   > password=Hunter42Secret. Give me a step-by-step plan to investigate the duplicate
   > charge and draft a short apology message to the customer.*
4. **Read the answer** — complete, correct, with the real values in it.
5. **Then the reveal** — the purple panel: *"Exactly what was sent to api.openai.com"*
   shows only `[EMAIL_1]`, `[AADHAAR_1]`, `[CREDIT_CARD_1]`… Point at the chips:
   *Wire DLP: clean · 0 sensitive values sent · vault stayed local.*
   **This is the moment. Pause here.**
6. **Live Incident Demo tab** — run the SEV-1: unsafe fix DENIED, safe fix needs consent,
   approve once, execution + verification + immutable audit timeline.
7. **Close:** "Best-model intelligence, zero data custody, and agents that physically
   cannot go around the rules — with cryptographic receipts for all of it."

---

## 8. Anticipated questions (and honest answers)

- **"Isn't redaction lossy? Do answers get worse?"** We don't redact — we *substitute*
  with stable typed tokens, so relationships and non-sensitive context survive. The
  answer is re-hydrated, so the user loses nothing.
- **"What if the detectors miss something?"** Two independent layers: the wire-level DLP
  re-scans the final bytes, auto-seals residuals, and refuses to transmit anything it
  can't prove clean — while still answering locally. Fail-safe, not fail-open.
- **"Can OpenAI correlate placeholders across requests?"** The vault is per-request and
  ephemeral; tokens carry no entropy from the original values (they're counters).
- **"What about the provider needing SOME text to answer?"** True — and stated honestly:
  placeholder text does leave. The claim is precise: *zero sensitive values* leave, and
  every response proves it (`sensitive_values_sent: 0`, wire preview, DLP verdict).
- **"Is the TEE real hardware?"** Pluggable: simulated for demos; Nitro Enclaves,
  SEV-SNP, TDX, Azure/GCP Confidential supported in the attestation contract, plus a
  GPU-TEE lane for private inference.

---

## 9. Feature checklist (for slides)

- Sealed Relay: external LLM answers, zero sensitive data on the wire (verified per-request)
- Pseudonymization Vault: 20+ detectors incl. India IDs (Aadhaar/PAN/GSTIN), stable tokens, local re-hydration
- Wire-level egress DLP: exact-bytes verification, auto-reseal, fail-safe local fallback
- Egress pinning: one approved provider host; witness-checked deny-by-default for all else
- Fully sealed modes: local knowledge, local TEE model, encrypted confidential inference
- Attestation chain: hardware → boot → software → GPU, fresh references, fail-closed
- Six always-on gates with a live plain-English status panel
- Multi-agent incident response governed by PERMIT / DENY / CONSENT_NEEDED
- One-time, hash-bound JIT approvals; blast-radius scoring
- Tenant/org/region data-boundary enforcement with per-cloud allowlists
- Tamper-evident, content-free, externally anchored audit trail
- Proof-first UX: isolation proofs, wire previews, receipts — show, don't claim

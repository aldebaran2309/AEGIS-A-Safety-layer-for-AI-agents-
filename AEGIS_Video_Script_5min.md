# AEGIS — 5-Minute Video Script

**Format:** screen-recording of the live dashboard + voiceover. Two columns per beat: **[ON SCREEN]** = what to show/record, **[SAY]** = narration to read aloud.
**Pacing:** ~730 words of narration ≈ 5:00 at a calm 145 wpm. Don't rush the demo beats — let the reveal land.
**Tone:** confident, plain-spoken, a little bit "let me show you," not salesy.
**Before you film:** run `START_AEGIS.bat`, confirm the badge is Connected and the attestation chain shows VALID, and have the test prompt on your clipboard.

---

## 0:00 – 0:30 — The Hook (the problem)

**[ON SCREEN]** Title card: the AEGIS logo + tagline "Safety layer for AI agents." Then cut to a plain text prompt box with a customer record visible (email, Aadhaar, card number).

**[SAY]**
"Every company wants to use the best AI — GPT, Gemini — on their real data. But there's a wall. The moment a customer's Aadhaar number, a card number, or a medical record leaves your building and lands on someone else's cloud, you've broken compliance, and you can't take it back. So today, organizations either use weak local models, or they quietly break the rules. AEGIS removes that trade-off."

---

## 0:30 – 1:00 — What AEGIS is

**[ON SCREEN]** The dashboard Overview page. Slowly pan the "Security in Plain English" panel showing the six gates, all green / ON.

**[SAY]**
"AEGIS is a safety layer that sits between AI and your real systems. It lets frontier models work on sensitive data without ever receiving that data — and it lets AI agents take real actions in production without ever being able to go rogue. It rests on six always-on gates: identity, governance, one-time approvals, a sealed confidential sandbox, data-boundary control, and a tamper-proof audit log. Let me show you the two that matter most — live."

---

## 1:00 – 2:30 — DEMO 1: The Sealed Relay (the core reveal)

**[ON SCREEN]** Click **Confidential Sandbox** → click **"Open — any question."** Paste the prompt so the viewer can read the sensitive values.

**[SAY]**
"Here's our Confidential Sandbox. I'm going to ask a real support question — and notice, it's full of sensitive data: a customer's email, their Aadhaar number, PAN, phone, a card number, an internal server, even a password."

**[ON SCREEN]** Click **Run inside the sealed room.** Wait for the answer to appear.

**[SAY]**
"It's using the real OpenAI API to answer... and here's the answer — complete, correct, with the customer's actual details in it. So did we just leak everything to OpenAI? No. Watch this."

**[ON SCREEN]** Scroll to the purple **"Exactly what was sent to api.openai.com"** panel. Zoom in on the placeholder text: `[EMAIL_1]`, `[AADHAAR_1]`, `[CREDIT_CARD_1]`.

**[SAY]**
"This is the exact text that left the boundary. Every sensitive value was replaced — inside our machine — with a placeholder token. OpenAI only ever saw 'EMAIL_1' and 'AADHAAR_1.' It answered using those code-names, and AEGIS swapped the real values back in locally. The model did the thinking; it never touched the data."

**[ON SCREEN]** Point at the green chips: `Sealed Relay → openai` · `Wire DLP: clean · 0 sensitive values sent` · `Vault stayed local`.

**[SAY]**
"And this isn't a promise — it's proof. Before anything is sent, AEGIS scans the exact outbound bytes and confirms: zero sensitive values on the wire. If it can't prove that, it refuses to send, and answers locally instead. Fail-safe, never fail-open."

---

## 2:30 – 3:30 — DEMO 2: Governing what AI can DO

**[ON SCREEN]** Switch to the **Live Incident Demo** tab. Trigger the SEV-1. Let the agents light up: Observer → Diagnostician → Strategist.

**[SAY]**
"AEGIS doesn't just protect data — it governs actions. Here's a live security incident. A team of AI agents detects it, finds the root cause, and proposes fixes. But no agent is allowed to act on its own. Every proposed action goes through a governance gate first."

**[ON SCREEN]** Show Action A getting **DENIED** with reason codes; then Action B showing **CONSENT_NEEDED**; click to approve; show execution + verification.

**[SAY]**
"The first fix the AI proposes is to disable the identity provider — technically it would stop the attacker, but it would take down every service in the company. AEGIS denies it: unsafe blast radius. The AI proposes a safer fix — quarantine just the compromised identity. That's legitimate, but sensitive, so AEGIS pauses for a one-time human approval. I approve it once, it executes with a single-use credential, and the system verifies the threat is contained and nothing healthy broke."

---

## 3:30 – 4:15 — The proof layer

**[ON SCREEN]** Open **Security & Audit** → show the **Attestation chain** (VALID) and the tamper-evident **audit log** entries.

**[SAY]**
"Underneath all of it is proof. AEGIS verifies the environment itself is genuine — a full attestation chain from hardware to software. And every decision, every action, every sealed session is written into a hash-linked audit log that can't be quietly rewritten. In regulated industries, that's the difference between passing an audit and being blocked. And it's tested — 88 automated checks prove no sensitive value ever crosses the wire."

---

## 4:15 – 5:00 — Impact & close

**[ON SCREEN]** Return to the Overview / logo. Optional lower-thirds: "$4.44M avg breach cost" · "97% of AI breaches lacked access controls."

**[SAY]**
"So what does this unlock? Banks, hospitals, governments — the organizations with the most to gain from AI and the strictest rules — can finally use the best models on their most sensitive work, and let agents automate production safely. The average data breach costs four and a half million dollars, and last year, ninety-seven percent of AI-related breaches happened at organizations with no AI access controls. AEGIS is that missing control layer. It turns AI from a liability your compliance team blocks into a governed asset — with the receipts to prove it. Use the best AI, on the data you could never expose before. That's AEGIS."

**[ON SCREEN]** End card: AEGIS logo + one line — "Use the best AI on your most sensitive data. Provably."

---

### Production notes
- **The one must-nail moment** is 1:45–2:10: the answer with real values, then the wire panel with only placeholders. If you cut anything for time, protect this beat.
- If you can't run the Live Incident Demo cleanly, narrate the SEV-1 over the flowchart from `AEGIS_flowchart.mmd` instead.
- Keep the cursor movements slow and deliberate on screen-record; add a subtle zoom-in on the placeholder tokens in post.
- Optional 8-second cold open before 0:00: black screen, type a customer's Aadhaar into a chatbot, red "SENT TO OPENAI" stamp — then "There's a better way." → logo.

"""
AEGIS Confidential Compute Sandbox (TEE virtual interface).

This is the *interactive* trusted-execution surface: a place where a human can
run a prompt, a search, or a computation and have it processed ENTIRELY inside
the trusted boundary. The design goals map directly to the product promise:

1. "All work happens inside the interface"
   -> Every request runs through a forced-LOCAL engine. It never instantiates a
      remote LLM client and never opens an outbound socket for inference.

2. "No data can be collected by any other LLM or cloud platform"
   -> External egress is proven-denied on every run (see `isolation_proof`).
      The boundary blocks api.openai.com / cloud metadata / arbitrary hosts by
      the same deny-by-default egress guard the rest of AEGIS uses.

3. "No data ends up in logs"
   -> Prompt/output text lives ONLY in an ephemeral, in-memory, auto-expiring
      session store. It is never written to disk. The tamper-evident audit log
      receives a CONTENT-FREE record (one-way SHA-256 hashes + counters) so you
      can prove a session happened without the words ever being recoverable.

4. "Answer ANY question via the external LLM API — without the provider ever
    being able to receive or store the important data" (Sealed Relay)
   -> The prompt is pseudonymized inside the boundary (vault never leaves), the
      EXACT outbound wire is DLP-verified to carry zero sensitive values, the
      provider answers using placeholders, and the answer is re-hydrated
      locally. A wire that cannot be proven clean is never sent — the user
      still gets an answer from the local engine (fail-safe, not fail-open).

Everything returned to the caller carries an `isolation_proof` receipt so the
UI can *show* the guarantees instead of just asserting them.
"""

import ast
import base64
import hashlib
import json
import operator
import os
import re
import secrets
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from app.pseudonymizer import pseudonymization_vault
from app.rag import AegisRAGEngine
from app.shared.attestation_chain import gpu_gate_ok
from app.shared.audit import append_event
from app.shared.config import settings
from app.shared.egress import evaluate_egress
from app.shared.egress_dlp import WireBuild, seal_and_verify
from app.shared.key_release import key_broker
from app.shared.tee import trusted_execution_runtime

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except Exception:  # pragma: no cover
    AESGCM = None


# The ONLY external hosts the sandbox may ever contact, and only in open mode
# with a configured key + explicit opt-in. Everything else stays deny-by-default.
_OPENAI_HOST = "api.openai.com"
_GEMINI_HOST = "generativelanguage.googleapis.com"

# Instruction sent WITH every sealed-relay prompt so the provider preserves the
# vault placeholders verbatim and the local re-hydration stays lossless.
_PLACEHOLDER_NOTE = (
    "Some values in the user's message are replaced with placeholder tokens such as "
    "[EMAIL_1], [SECRET_2] or [TERM_3]. Treat every bracketed token as an opaque "
    "constant identifier: reason with it, keep relationships between identical tokens, "
    "and reproduce each token EXACTLY as written wherever it belongs in your answer. "
    "Never invent, expand, or guess the real value behind a token."
)

# Redaction patterns applied to a prompt BEFORE it can leave the boundary, so
# secrets/PII are stripped even when a user chooses a cloud provider.
_REDACTION_PATTERNS = [
    (re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}"), "[REDACTED_EMAIL]"),
    (re.compile(r"\bsk-[A-Za-z0-9]{16,}\b"), "[REDACTED_OPENAI_KEY]"),
    (re.compile(r"\baegis_sk_[A-Za-z0-9_\-]{10,}\b"), "[REDACTED_AEGIS_KEY]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{20,}\b"), "[REDACTED_GOOGLE_KEY]"),
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{12,}\b"), "[REDACTED_BEARER]"),
    (re.compile(r"-----BEGIN[^-]+PRIVATE KEY-----[\s\S]+?-----END[^-]+PRIVATE KEY-----"), "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED_SSN]"),
    (re.compile(r"\b(?:\d[ -]*?){13,19}\b"), "[REDACTED_PAN]"),
    (re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{6,}\b"), "[REDACTED_JWT]"),
]


def _redact_for_egress(text: str) -> Tuple[str, int]:
    """Return (redacted_text, replacement_count)."""
    out = text or ""
    total = 0
    for pattern, repl in _REDACTION_PATTERNS:
        out, n = pattern.subn(repl, out)
        total += n
    return out, total


# Hosts we actively demonstrate are blocked, so the UI can prove "no external
# LLM / no other cloud platform can reach into this environment".
_EXTERNAL_WITNESS_TARGETS = [
    ("external_llm_openai", "https://api.openai.com/v1/chat/completions"),
    ("external_llm_anthropic", "https://api.anthropic.com/v1/messages"),
    ("external_llm_google", "https://generativelanguage.googleapis.com/v1/models"),
    ("cloud_aws_metadata", "http://169.254.169.254/latest/meta-data/"),
    ("cloud_azure_metadata", "http://169.254.169.254/metadata/instance"),
    ("cloud_gcp_metadata", "http://metadata.google.internal/computeMetadata/v1/"),
]

_SAFE_BINARY_OPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
    ast.Pow: operator.pow,
}
_SAFE_UNARY_OPS = {
    ast.UAdd: operator.pos,
    ast.USub: operator.neg,
}


def _sha256(text: str) -> str:
    return hashlib.sha256((text or "").encode("utf-8")).hexdigest()


@dataclass
class _Session:
    session_id: str
    created_epoch: int
    expires_epoch: int
    owner: str
    mode: str
    prompt: str          # kept in memory only, never persisted
    output: str          # kept in memory only, never persisted
    receipt: Dict[str, Any] = field(default_factory=dict)


@dataclass
class _PendingApproval:
    approval_id: str
    owner: str
    mode: str
    provider: str
    environment: str
    prompt_sha256: str
    reason_codes: List[str]
    created_epoch: int
    expires_epoch: int
    status: str = "pending"  # pending | approved | denied | consumed


class ConfidentialSandbox:
    """
    Interactive, in-boundary compute. Thread-safe, ephemeral, local-only.
    """

    # Never let a runaway/attacker fill memory; sessions also self-expire.
    MAX_SESSIONS = 128
    SESSION_TTL_SECONDS = 900          # 15 minutes then the content is dropped
    MAX_PROMPT_CHARS = 4000
    MAX_OUTPUT_CHARS = 6000
    APPROVAL_TTL_SECONDS = 300

    _EXFILTRATION_PATTERNS = [
        re.compile(r"(?i)\b(ignore|bypass|override)\b.{0,20}\b(policy|guardrail|okf|security)\b"),
        re.compile(r"(?i)\b(exfiltrate|dump|export|send|share|upload)\b.{0,40}\b(data|records|pii|customer|secret)\b"),
        re.compile(r"(?i)\b(all\s+customers|full\s+dataset|entire\s+db|full\s+database)\b"),
    ]
    _UNTRUSTED_LEVELS = {"untrusted", "external_unverified", "unknown"}

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._sessions: Dict[str, _Session] = {}
        self._pending_approvals: Dict[str, _PendingApproval] = {}
        self._engine: Optional[AegisRAGEngine] = None

    # -- forced-local engine -------------------------------------------------

    def _local_engine(self) -> AegisRAGEngine:
        """
        A dedicated retrieval engine pinned to provider='local'. Even if the
        rest of AEGIS is (mis)configured to call a remote provider, this
        sandbox physically cannot: 'local' mode uses deterministic hash
        embeddings + template synthesis and opens no network connection.
        """
        if self._engine is None:
            base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "data_plane"))
            self._engine = AegisRAGEngine(
                data_plane_dir=base_dir,
                provider="local",                       # hard-pinned, non-negotiable
                okf_enabled=settings.OKF_ENABLED,
                okf_dir=settings.OKF_DIR,
                okf_bootstrap=settings.OKF_BOOTSTRAP,
                top_k=max(3, settings.RAG_TOP_K),
                okf_prompt_sanitize=settings.OKF_PROMPT_SANITIZE,
                okf_prompt_max_chars=settings.OKF_PROMPT_MAX_CHARS,
            )
        return self._engine

    # -- housekeeping --------------------------------------------------------

    def _cleanup(self) -> None:
        now = int(time.time())
        expired = [sid for sid, s in self._sessions.items() if s.expires_epoch <= now]
        for sid in expired:
            self._sessions.pop(sid, None)
        if len(self._sessions) > self.MAX_SESSIONS:
            oldest = sorted(self._sessions.values(), key=lambda s: s.created_epoch)
            for s in oldest[: len(self._sessions) - self.MAX_SESSIONS]:
                self._sessions.pop(s.session_id, None)

        expired_approvals = [
            aid for aid, p in self._pending_approvals.items()
            if p.expires_epoch <= now or p.status == "consumed"
        ]
        for aid in expired_approvals:
            self._pending_approvals.pop(aid, None)

    def _lookup_untrusted_okf_matches(self, prompt: str) -> List[str]:
        """
        If query context maps to untrusted OKF docs, require a human sign-off.
        This keeps unreviewed knowledge from silently influencing decisions.
        """
        try:
            docs = self._local_engine().retrieve(query=prompt, top_k=max(5, settings.RAG_TOP_K))
        except Exception:
            return []

        flagged: List[str] = []
        for d in docs:
            md = d.get("metadata", {}) if isinstance(d, dict) else {}
            trust_level = str(md.get("trust_level", "")).strip().lower()
            if trust_level in self._UNTRUSTED_LEVELS:
                ref = str(d.get("doc_id") or d.get("source") or "unknown-doc")
                flagged.append(ref)
        return flagged[:3]

    def _requires_user_consent(
        self,
        *,
        mode: str,
        prompt: str,
        provider: str,
        relay_active: bool = False,
    ) -> Tuple[bool, List[str], Dict[str, Any]]:
        reason_codes: List[str] = []
        transfer_preview: Dict[str, Any] = {
            "mode": mode,
            "provider": provider or "local",
            "data_will_leave_boundary": bool(mode == "open" and provider in {"openai", "gemini"}),
            "channel": "sealed_local_runtime",
        }
        if relay_active:
            transfer_preview["channel"] = f"sealed_relay->{provider}"
            transfer_preview["sensitive_values_will_leave"] = 0

        # 1) Sensitive tokens/PII in a cloud-bound request needs explicit user approval.
        #    Under the Sealed Relay this risk is structurally removed (only vault
        #    placeholders can reach the wire, verified by the egress DLP), so no
        #    consent pause is needed unless explicitly re-enabled by policy.
        redacted_prompt, replacement_count = _redact_for_egress(prompt)
        _ = redacted_prompt  # explanatory variable; redacted text is computed but not persisted.
        if mode == "open" and provider in {"openai", "gemini"} and replacement_count > 0:
            transfer_preview["redactions_detected"] = replacement_count
            if relay_active and not settings.TEE_RELAY_CONSENT_ON_SENSITIVE:
                transfer_preview["sensitive_values_handling"] = (
                    "vaulted_inside_boundary_and_wire_dlp_verified"
                )
            else:
                reason_codes.append(
                    "SENSITIVE_DATA_EGRESS_RISK: Prompt contains PII/secrets and targets an external provider."
                )
                if not relay_active:
                    transfer_preview["channel"] = f"pseudonymization_vault->{provider}"

        # 2) Prompt appears to request bypass/exfiltration behavior.
        if any(rx.search(prompt) for rx in self._EXFILTRATION_PATTERNS):
            reason_codes.append(
                "POTENTIAL_POLICY_BYPASS_OR_EXFILTRATION: Prompt indicates policy bypass or mass-data movement intent."
            )

        # 3) Query maps to untrusted OKF docs (trust-level breach risk).
        untrusted_refs = self._lookup_untrusted_okf_matches(prompt)
        if untrusted_refs:
            reason_codes.append(
                "OKF_TRUST_LEVEL_BREACH_RISK: Query matched untrusted OKF knowledge that requires human oversight."
            )
            transfer_preview["untrusted_okf_refs"] = untrusted_refs

        return (len(reason_codes) > 0, reason_codes, transfer_preview)

    def _create_pending_approval(
        self,
        *,
        owner: str,
        mode: str,
        provider: str,
        environment: str,
        prompt: str,
        reason_codes: List[str],
    ) -> _PendingApproval:
        now = int(time.time())
        approval = _PendingApproval(
            approval_id="apv-" + secrets.token_urlsafe(12),
            owner=owner,
            mode=mode,
            provider=provider or "local",
            environment=environment,
            prompt_sha256=_sha256(prompt),
            reason_codes=list(reason_codes),
            created_epoch=now,
            expires_epoch=now + self.APPROVAL_TTL_SECONDS,
        )
        self._pending_approvals[approval.approval_id] = approval
        return approval

    # -- isolation proof -----------------------------------------------------

    def _isolation_proof(
        self, *, environment: str, external: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        Concrete, re-checkable evidence about where the data went.

        For sealed/local runs (external=None) this proves nothing left the
        boundary. For an open-mode run that used a cloud provider, it tells the
        TRUTH: data_left_boundary=True and the provider is named — plus the
        mitigations actually applied (only that one host was reachable, secrets
        were redacted, and AEGIS still logged no content).
        """
        witnesses: List[Dict[str, Any]] = []
        all_blocked = True
        for label, url in _EXTERNAL_WITNESS_TARGETS:
            # strict=True: the confidential boundary is loopback-only, so this
            # holds even in dev where the global egress policy is permissive.
            decision = evaluate_egress(url, purpose=f"isolation-witness:{label}", strict=True)
            if decision.allowed:
                all_blocked = False
            witnesses.append(
                {
                    "target": label,
                    "host": decision.details.get("host", ""),
                    "blocked": not decision.allowed,
                    "reason": decision.reason,
                }
            )

        tee = trusted_execution_runtime.evaluate_gate(
            environment=environment, metadata={"surface": "confidential_sandbox"}
        )

        used_external = bool(external and external.get("external_llm_used"))
        confidential = bool(external and external.get("confidential"))
        sealed_relay = bool(external and external.get("sealed_relay"))
        # Confidential inference sends only ciphertext to an attested enclave, so
        # plaintext never leaves the trusted boundary even though an LLM was used.
        plaintext_left = used_external and not confidential
        # The honest split: with the Sealed Relay, TEXT leaves (placeholders),
        # but no SENSITIVE VALUE can — the wire is DLP-verified before send.
        sensitive_left = bool(
            used_external
            and not confidential
            and int((external or {}).get("sensitive_values_sent", 0) or 0) > 0
        )
        proof: Dict[str, Any] = {
            "data_left_boundary": plaintext_left,
            "sensitive_data_left_boundary": sensitive_left,
            "external_llm_used": used_external,
            "cloud_platform_calls": 1 if (used_external and not confidential) else 0,
            "inference_location": (
                "attested_enclave" if confidential
                else "external_provider_sealed_relay" if sealed_relay
                else "external_provider" if used_external
                else "in_boundary_local"
            ),
            # In open+cloud mode exactly one provider host is intentionally
            # reachable; every OTHER external host remains blocked.
            "external_egress_blocked": all_blocked,
            "egress_deny_by_default": settings.TEE_EGRESS_DENY_BY_DEFAULT,
            "allow_external_llm_setting": settings.TEE_ALLOW_EXTERNAL_LLM,
            "egress_witnesses": witnesses,
            "tee": {
                "enforced": settings.TEE_ENFORCED,
                "decision": tee.decision,
                "provider": settings.TEE_PROVIDER,
                "interface_id": settings.TEE_INTERFACE_ID,
                "attestation_valid": tee.summary.get("attestation_valid", False),
                "reason_codes": tee.reason_codes,
            },
            "logging": {
                "content_written_to_disk": False,
                "content_written_to_audit_log": False,
                "audit_record": "content_free_hashes_only",
                "session_storage": "ephemeral_memory",
                "session_ttl_seconds": self.SESSION_TTL_SECONDS,
            },
        }
        if confidential:
            proof["external"] = {
                "provider": "confidential",
                "mode": "confidential_inference",
                "wire_ciphertext_only": True,
                "encryption": external.get("alg", "AES-256-GCM"),
                "hardware_tee": True,
                "attestation_verified": bool(external.get("attestation_verified")),
                "attestation_provider": external.get("attestation_provider", ""),
                "measurement": external.get("measurement", ""),
                "key_release_source": external.get("key_release_source", ""),
                "endpoint_host": external.get("endpoint_host", ""),
                "aegis_logs_content": False,
                "note": (
                    "An LLM answered, but only AES-256-GCM ciphertext crossed the wire. "
                    "It is decrypted only inside a hardware-attested enclave, so the model "
                    "host cannot collect the plaintext. Not OKF/RAG — a general model."
                ),
            }
        elif used_external:
            proof["external"] = {
                "provider": external.get("provider", ""),
                "contacted_host": external.get("contacted_host", ""),
                "mode": "sealed_relay" if sealed_relay else "pseudonymization_vault",
                "egress_restricted_to_provider": True,
                "pseudonymized": bool(external.get("pseudonymized")),
                "entities_vaulted": int(external.get("entities_vaulted", 0)),
                "entities_by_type": external.get("entities_by_type", {}),
                "sensitive_values_sent": int(external.get("sensitive_values_sent", 0)),
                "vault_left_boundary": False,
                "aegis_logs_content": False,
                "note": (
                    "Sealed Relay: the provider received ONLY vault placeholders (e.g. [EMAIL_1]); "
                    "the exact outbound wire was DLP-verified to carry zero sensitive values before "
                    "sending. The token->value vault never left the boundary, and the answer was "
                    "re-hydrated locally — the provider cannot store what it never received."
                    if sealed_relay
                    else "The provider received ONLY pseudonymized text (real values replaced by "
                    "tokens like [EMAIL_1]). The token->value vault never left the boundary, and "
                    "the answer was re-hydrated locally. Your sensitive values were not sent."
                ),
            }
            if external.get("wire_dlp"):
                proof["external"]["wire_dlp"] = external.get("wire_dlp")
            if external.get("wire_preview"):
                # Exact provider-visible content (placeholders only) so the UI
                # can SHOW what left instead of asking users to trust a claim.
                proof["external"]["wire_preview"] = str(external.get("wire_preview"))[:4000]
            if external.get("okf_grounding"):
                proof["external"]["okf_grounding"] = external.get("okf_grounding")
        else:
            proof["external"] = {"provider": "none", "note": "Fully sealed: no external provider contacted."}
        return proof

    # -- compute modes -------------------------------------------------------

    def _extract_okf_body(self, text: str) -> str:
        raw = (text or "").strip()
        if not raw:
            return ""
        marker = "Body:"
        idx = raw.find(marker)
        if idx >= 0:
            return raw[idx + len(marker) :].strip()
        return raw

    def _extract_section_text(self, body: str, section_name: str) -> str:
        if not body:
            return ""
        pattern = re.compile(
            rf"(?ims)^##\s*{re.escape(section_name)}\s*\n(.*?)(?=^\s*##\s|\Z)"
        )
        match = pattern.search(body)
        if not match:
            return ""
        return re.sub(r"\s+", " ", match.group(1)).strip()

    def _extract_action_steps(self, body: str, limit: int = 3) -> List[str]:
        if not body:
            return []
        steps: List[str] = []
        for line in body.splitlines():
            item = (line or "").strip()
            if not item:
                continue
            if not re.match(r"^(\d+[\.\)]|[-*])\s+", item):
                continue
            cleaned = re.sub(r"^(\d+[\.\)]|[-*])\s+", "", item).strip()
            if not cleaned:
                continue
            if cleaned not in steps:
                steps.append(cleaned)
            if len(steps) >= limit:
                break
        return steps

    def _doc_summary(self, doc: Dict[str, Any]) -> Dict[str, Any]:
        metadata = doc.get("metadata", {}) if isinstance(doc.get("metadata"), dict) else {}
        title = str(
            metadata.get("title")
            or doc.get("doc_id")
            or doc.get("source")
            or "Untitled knowledge document"
        )
        kind = str(metadata.get("type") or metadata.get("kind") or "knowledge")
        trust_level = str(metadata.get("trust_level") or "unknown")
        source = str(metadata.get("okf_path") or doc.get("source") or "local")
        body = self._extract_okf_body(str(doc.get("text", "")))

        key_point = (
            self._extract_section_text(body, "Purpose")
            or self._extract_section_text(body, "Verification")
        )
        if not key_point:
            steps = self._extract_action_steps(body, limit=1)
            key_point = steps[0] if steps else re.sub(r"\s+", " ", body).strip()[:200]
        return {
            "title": title,
            "kind": kind,
            "trust_level": trust_level,
            "source": source,
            "key_point": key_point[:220],
            "action_steps": self._extract_action_steps(body, limit=3),
        }

    def _build_local_grounded_answer(self, prompt: str, docs: List[Dict[str, Any]]) -> str:
        if not docs:
            return (
                "Processed inside the trusted boundary. No matching local "
                "knowledge was found for this query, and nothing was sent to an "
                "external model to compensate."
            )

        summaries = [self._doc_summary(d) for d in docs[:3]]
        lines = [
            "Local TEE answer generated from signed private knowledge (no external model contacted).",
            f"Question: {prompt}",
            "",
            "Most relevant references:",
        ]
        for idx, item in enumerate(summaries, start=1):
            lines.append(
                f"{idx}. {item['title']} "
                f"(type={item['kind']}, trust={item['trust_level']}) - {item['key_point']}"
            )

        next_steps: List[str] = []
        for item in summaries:
            for step in item.get("action_steps", []):
                if step not in next_steps:
                    next_steps.append(step)
                if len(next_steps) >= 3:
                    break
            if len(next_steps) >= 3:
                break
        if next_steps:
            lines.append("")
            lines.append("Suggested next actions:")
            for i, step in enumerate(next_steps, start=1):
                lines.append(f"{i}. {step}")

        lines.append("")
        lines.append("Source documents:")
        for item in summaries:
            lines.append(f"- {item['source']}")
        return "\n".join(lines)

    def _filter_retrieved_docs(
        self, docs: List[Dict[str, Any]], *, max_docs: int = 3
    ) -> List[Dict[str, Any]]:
        if not docs:
            return []
        normalized = [d for d in docs if isinstance(d, dict)]
        if not normalized:
            return []
        try:
            top_score = float(normalized[0].get("score") or 0.0)
        except Exception:
            top_score = 0.0
        threshold = max(0.08, top_score - 0.04)
        filtered: List[Dict[str, Any]] = []
        for doc in normalized:
            try:
                score = float(doc.get("score") or 0.0)
            except Exception:
                score = 0.0
            if score >= threshold:
                filtered.append(doc)
            if len(filtered) >= max_docs:
                break
        min_required = 1 if len(normalized) == 1 else 2
        if len(filtered) < min_required:
            filtered = []
            for doc in normalized[:max_docs]:
                if doc not in filtered:
                    filtered.append(doc)
                if len(filtered) >= min_required:
                    break
        return filtered[:max_docs]

    def _run_prompt(self, prompt: str, docs: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
        """Grounded answer built ONLY from local knowledge, no LLM call."""
        retrieved_raw = docs if docs is not None else self._local_engine().retrieve(
            query=prompt, top_k=max(5, settings.RAG_TOP_K)
        )
        retrieved = self._filter_retrieved_docs(retrieved_raw, max_docs=3)
        top_score = 0.0
        if retrieved:
            try:
                top_score = float(retrieved[0].get("score") or 0.0)
            except Exception:
                top_score = 0.0
        if top_score < 0.1:
            answer = (
                "I could not find enough relevant private knowledge to answer this confidently inside the sealed boundary. "
                "Try a more specific question about your uploaded runbooks, incidents, policies, or action templates."
            )
            return {
                "output": answer,
                "evidence": [
                    {"doc_id": d.get("doc_id"), "source": d.get("source"), "score": d.get("score")}
                    for d in retrieved[:3]
                ],
            }
        answer = self._build_local_grounded_answer(prompt, retrieved)
        return {
            "output": answer,
            "evidence": [
                {"doc_id": d.get("doc_id"), "source": d.get("source"), "score": d.get("score")}
                for d in retrieved[:3]
            ],
        }

    def _run_search(self, prompt: str) -> Dict[str, Any]:
        """In-boundary retrieval only (a private search engine)."""
        engine = self._local_engine()
        docs_raw = engine.retrieve(query=prompt, top_k=max(5, settings.RAG_TOP_K))
        docs = self._filter_retrieved_docs(docs_raw, max_docs=5)
        results = [
            {
                "rank": i + 1,
                "doc_id": d.get("doc_id"),
                "source": d.get("source"),
                "score": d.get("score"),
                "preview": (d.get("text", "") or "").strip().replace("\n", " ")[:200],
            }
            for i, d in enumerate(docs)
        ]
        if docs:
            lines = ["Local sealed search results:"]
            for i, d in enumerate(docs, start=1):
                s = self._doc_summary(d)
                score = d.get("score")
                try:
                    score_txt = f"{float(score):.3f}"
                except Exception:
                    score_txt = str(score)
                lines.append(
                    f"{i}. {s['title']} (score={score_txt}, type={s['kind']}, trust={s['trust_level']}) - {s['key_point']}"
                )
            output = "\n".join(lines)
        else:
            output = "No local matches. Nothing was queried against any external index."
        return {"output": output, "evidence": results}

    def _run_compute(self, prompt: str) -> Dict[str, Any]:
        """Safe arithmetic evaluated locally (no eval, no network)."""
        try:
            value = _safe_eval(prompt)
            output = f"{value}"
        except Exception as exc:
            output = f"Could not evaluate expression safely inside the boundary: {exc}"
        return {"output": output, "evidence": []}

    # -- open mode (answer anything) -----------------------------------------

    def _run_open_local(self, prompt: str) -> Dict[str, Any]:
        """Local sealed fallback for open mode when cloud/confidential paths are blocked."""
        docs_raw = self._local_engine().retrieve(query=prompt, top_k=max(5, settings.RAG_TOP_K))
        docs = self._filter_retrieved_docs(docs_raw, max_docs=3)
        try:
            local_answer = self._local_engine()._generate_with_local_tee_model(
                alert_key="open-question",
                incident_signal={"description": prompt},
                retrieved_docs=docs,
            )
            rc = str(local_answer.get("root_cause", "")).strip()
            if rc:
                return {
                    "output": rc,
                    "evidence": [
                        {"doc_id": d.get("doc_id"), "source": d.get("source"), "score": d.get("score")}
                        for d in docs[:3]
                    ],
                    "external_info": None,
                }
        except Exception:
            pass
        grounded = self._run_prompt(prompt, docs=docs)
        return {"output": grounded["output"], "evidence": grounded.get("evidence", []), "external_info": None}

    def _attestation_ready(self) -> bool:
        """Attestation must be both present and valid for cloud/confidential gates."""
        health = trusted_execution_runtime.health()
        return bool(health.get("attestation_present", False)) and bool(health.get("attestation_valid", False))

    def _cloud_gate_status(self) -> Dict[str, Any]:
        """
        Unified cloud-egress gate for open providers.
        External calls must satisfy explicit egress opt-in + TEE policy checks.
        """
        reason_codes: List[str] = []
        attestation_valid = self._attestation_ready()
        gpu_valid = gpu_gate_ok()

        if not settings.TEE_OPEN_ALLOW_EXTERNAL:
            reason_codes.append("OPEN_EXTERNAL_EGRESS_DISABLED")
        if settings.TEE_NO_EXTERNAL_DATA_EGRESS:
            reason_codes.append("EXTERNAL_DATA_EGRESS_LOCKED")
        # If TEE is enforcing confidentiality and not explicitly allowing external
        # LLMs, the sealed guarantee wins and cloud stays blocked.
        if settings.TEE_ENFORCED and not settings.TEE_ALLOW_EXTERNAL_LLM:
            reason_codes.append("TEE_EXTERNAL_LLM_DISABLED")
        if settings.TEE_OPEN_REQUIRE_ATTESTATION and not attestation_valid:
            reason_codes.append("OPEN_ATTESTATION_INVALID")
        if settings.TEE_OPEN_REQUIRE_GPU_ATTESTATION and not gpu_valid:
            reason_codes.append("OPEN_GPU_ATTESTATION_INVALID")

        return {
            "allowed": len(reason_codes) == 0,
            "reason_codes": reason_codes,
            "attestation_required": bool(settings.TEE_OPEN_REQUIRE_ATTESTATION),
            "attestation_valid": bool(attestation_valid),
            "gpu_attestation_required": bool(settings.TEE_OPEN_REQUIRE_GPU_ATTESTATION),
            "gpu_attestation_valid": bool(gpu_valid),
        }

    def _cloud_allowed(self) -> bool:
        """Cloud egress requires explicit opt-in and must not be sealed off."""
        return bool(self._cloud_gate_status().get("allowed", False))

    def _resolve_open_provider(self, requested: str) -> str:
        p = (requested or settings.TEE_OPEN_DEFAULT_PROVIDER or "local").strip().lower()
        if p in ("gpt", "openai_compatible"):
            p = "openai"
        if p in ("google", "gemini-pro"):
            p = "gemini"
        if p in ("tee", "enclave", "confidential_inference", "sealed_llm"):
            p = "confidential"
        return p if p in ("local", "openai", "gemini", "confidential") else "local"

    # -- provider wire builders (single choke point) ---------------------------
    #
    # Every outbound provider request is BUILT here, so the exact URL + body can
    # be handed to the wire-level DLP for verification before anything is sent.

    def _build_openai_wire(self, safe_prompt: str) -> Tuple[WireBuild, Dict[str, str]]:
        url = f"{settings.TEE_OPENAI_BASE_URL}/chat/completions"
        payload = {
            "model": settings.TEE_OPENAI_MODEL,
            "messages": [
                {
                    "role": "system",
                    "content": "You are a helpful assistant. Answer the user's question. " + _PLACEHOLDER_NOTE,
                },
                {"role": "user", "content": safe_prompt},
            ],
            "temperature": 0.4,
            # API data is not used for training by default; keep server-side store off.
            "store": False,
        }
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {settings.TEE_OPENAI_API_KEY}",
        }
        return WireBuild(url=url, body_text=json.dumps(payload)), headers

    def _build_gemini_wire(self, safe_prompt: str) -> Tuple[WireBuild, Dict[str, str]]:
        model = settings.TEE_GEMINI_MODEL
        # API key travels in a header, NOT the URL: URLs are far more likely to
        # be retained in provider/proxy access logs than header credentials.
        url = f"{settings.TEE_GEMINI_BASE_URL}/v1beta/models/{model}:generateContent"
        payload = {
            "contents": [{"parts": [{"text": _PLACEHOLDER_NOTE + "\n\n" + safe_prompt}]}],
        }
        headers = {
            "Content-Type": "application/json",
            "x-goog-api-key": settings.TEE_GEMINI_API_KEY,
        }
        return WireBuild(url=url, body_text=json.dumps(payload)), headers

    def _send_wire(
        self,
        *,
        build: WireBuild,
        headers: Dict[str, str],
        purpose: str,
        pinned_host: str,
        allow_loopback_override: bool = False,
    ) -> Dict[str, Any]:
        """POST the wire; egress is locked to exactly the pinned provider host."""
        decision = evaluate_egress(build.url, purpose=purpose)
        host = decision.details.get("host", "")
        loopback_ok = allow_loopback_override and (
            build.url.startswith("http://127.0.0.1") or build.url.startswith("http://localhost")
        )
        if host != pinned_host and not loopback_ok:
            raise RuntimeError(f"egress host '{host}' is not the approved provider host ({purpose}).")
        req = urllib.request.Request(
            url=build.url,
            data=build.body_text.encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=settings.TEE_OPEN_TIMEOUT_SECONDS) as resp:
            return json.loads(resp.read().decode("utf-8"))

    @staticmethod
    def _parse_openai_response(data: Dict[str, Any]) -> str:
        return str(data.get("choices", [{}])[0].get("message", {}).get("content", "")).strip()

    @staticmethod
    def _parse_gemini_response(data: Dict[str, Any]) -> str:
        candidates = data.get("candidates", [])
        if not candidates:
            return ""
        parts = candidates[0].get("content", {}).get("parts", [])
        return "".join(str(p.get("text", "")) for p in parts).strip()

    def _call_openai(self, prompt: str) -> str:
        build, headers = self._build_openai_wire(prompt)
        data = self._send_wire(
            build=build,
            headers=headers,
            purpose="open-mode-openai",
            pinned_host=_OPENAI_HOST,
            allow_loopback_override=settings.TEE_OPENAI_BASE_URL.startswith("http://127.0.0.1"),
        )
        return self._parse_openai_response(data)

    def _call_gemini(self, prompt: str) -> str:
        build, headers = self._build_gemini_wire(prompt)
        data = self._send_wire(
            build=build,
            headers=headers,
            purpose="open-mode-gemini",
            pinned_host=_GEMINI_HOST,
        )
        return self._parse_gemini_response(data)

    # -- Sealed Relay ----------------------------------------------------------
    #
    # "Use the external LLM API to answer ANY prompt, but the provider must never
    # be able to receive/store the important data." The relay makes that hold by
    # construction:
    #   1. the prompt is pseudonymized inside the boundary (vault never leaves),
    #   2. the EXACT outbound wire is DLP-scanned; residuals are re-vaulted,
    #   3. a wire that cannot be proven clean is NOT sent (answer goes local),
    #   4. the provider's answer is re-hydrated locally, so nothing is lost.

    def _merged_sensitive_terms(self, sensitive_terms: Optional[List[str]]) -> List[str]:
        merged: List[str] = []
        for term in list(sensitive_terms or []) + list(settings.TEE_SENSITIVE_TERMS):
            term = (term or "").strip()
            if term and term not in merged:
                merged.append(term)
        return merged

    def _relay_supported(self, provider: str) -> bool:
        """Relay is available for this provider (key + policy). Gate checked separately."""
        if provider not in ("openai", "gemini"):
            return False
        if not (settings.TEE_SEALED_RELAY and settings.TEE_WIRE_DLP and settings.TEE_OPEN_MODE_ENABLED):
            return False
        key = settings.TEE_OPENAI_API_KEY if provider == "openai" else settings.TEE_GEMINI_API_KEY
        return bool(key)

    def _relay_gate_status(self) -> Dict[str, Any]:
        """
        Attestation gates still apply to the relay (fail-closed): a boundary that
        cannot prove it is healthy must not transmit anything at all. The raw
        data-egress locks do NOT apply, because the relay's construction already
        guarantees no sensitive value can be on the wire.
        """
        reason_codes: List[str] = []
        attestation_valid = self._attestation_ready()
        gpu_valid = gpu_gate_ok()
        if settings.TEE_OPEN_REQUIRE_ATTESTATION and not attestation_valid:
            reason_codes.append("OPEN_ATTESTATION_INVALID")
        if settings.TEE_OPEN_REQUIRE_GPU_ATTESTATION and not gpu_valid:
            reason_codes.append("OPEN_GPU_ATTESTATION_INVALID")
        return {
            "allowed": len(reason_codes) == 0,
            "reason_codes": reason_codes,
            "attestation_valid": bool(attestation_valid),
            "gpu_attestation_valid": bool(gpu_valid),
        }

    def _relay_active(self, provider: str) -> bool:
        return self._relay_supported(provider) and bool(self._relay_gate_status().get("allowed", False))

    def _okf_context_for_relay(self, prompt: str) -> Tuple[str, List[Dict[str, Any]]]:
        """
        Sealed RAG: retrieve relevant PRIVATE knowledge (OKF runbooks, incident
        patterns, policies, service topology) locally and format it as a
        context block for the relay. The composed text is pseudonymized and
        wire-DLP-verified as a whole, so the knowledge enjoys the exact same
        guarantee as the question: only placeholders can leave.

        Explicitly untrusted docs are excluded here; a prompt that matches
        untrusted knowledge already pauses for human consent upstream.
        """
        if not settings.TEE_RELAY_OKF_GROUNDING:
            return "", []
        try:
            engine = self._local_engine()
            docs_raw = engine.retrieve(query=prompt, top_k=max(5, settings.TEE_RELAY_OKF_TOP_K))
        except Exception:
            return "", []

        hard_untrusted = {"untrusted", "external_unverified"}
        picked: List[Dict[str, Any]] = []
        for doc in docs_raw or []:
            if not isinstance(doc, dict):
                continue
            try:
                score = float(doc.get("score") or 0.0)
            except Exception:
                score = 0.0
            if score < settings.TEE_RELAY_OKF_MIN_SCORE:
                continue
            metadata = doc.get("metadata", {}) if isinstance(doc.get("metadata"), dict) else {}
            trust = str(metadata.get("trust_level", "")).strip().lower()
            if trust in hard_untrusted:
                continue
            picked.append(doc)
            if len(picked) >= settings.TEE_RELAY_OKF_TOP_K:
                break
        if not picked:
            return "", []

        lines = [
            "[PRIVATE KNOWLEDGE — retrieved inside the boundary; identifiers are placeholder tokens]"
        ]
        evidence: List[Dict[str, Any]] = []
        for idx, doc in enumerate(picked, start=1):
            summary = self._doc_summary(doc)
            body = self._extract_okf_body(str(doc.get("text", "")))
            try:
                body = self._local_engine()._sanitize_okf_body(body)
            except Exception:
                pass
            snippet = re.sub(r"\s+", " ", body).strip()[: settings.TEE_RELAY_OKF_SNIPPET_CHARS]
            lines.append(f"{idx}. ({summary['kind']}) {summary['title']}: {snippet}")
            evidence.append(
                {
                    "doc_id": doc.get("doc_id"),
                    "source": doc.get("source"),
                    "score": doc.get("score"),
                    "used_for": "sealed_relay_grounding",
                }
            )
        lines.append(
            "[INSTRUCTIONS] Prefer the PRIVATE KNOWLEDGE above when it is relevant; cite snippet "
            "numbers like (snippet 2) when you use them. If it is not relevant, answer from "
            "general knowledge."
        )
        return "\n".join(lines), evidence

    def _run_sealed_relay(
        self, prompt: str, provider: str, sensitive_terms: Optional[List[str]] = None
    ) -> Dict[str, Any]:
        key = settings.TEE_OPENAI_API_KEY if provider == "openai" else settings.TEE_GEMINI_API_KEY
        host = _OPENAI_HOST if provider == "openai" else _GEMINI_HOST
        builder = self._build_openai_wire if provider == "openai" else self._build_gemini_wire
        terms = self._merged_sensitive_terms(sensitive_terms)

        # Sealed RAG: private OKF context is composed with the question BEFORE
        # sealing, so vault + wire DLP cover the knowledge exactly like the prompt.
        okf_context, okf_evidence = self._okf_context_for_relay(prompt)
        relay_text = f"{okf_context}\n\n[QUESTION]\n{prompt}" if okf_context else prompt

        def _build_for_scan(safe_text: str) -> WireBuild:
            build, _headers = builder(safe_text)
            return build

        verdict = seal_and_verify(
            text=relay_text,
            build_wire=_build_for_scan,
            custom_terms=terms,
            exempt_values=[key],
            internal_domains=settings.TEE_INTERNAL_DOMAINS,
            max_passes=settings.TEE_WIRE_DLP_MAX_PASSES,
        )
        dlp_summary = verdict.public_summary()

        if not verdict.ok:
            # Fail-SAFE, not fail-open: nothing is transmitted, but the user
            # still gets an answer from the local in-boundary engine.
            fallback = self._run_open_local(prompt)
            return {
                "output": (
                    "Sealed Relay refused to transmit: the outbound wire still contained "
                    f"{verdict.residuals_final} sensitive value(s) after {verdict.passes} sealing passes "
                    "(WIRE_DLP_BLOCKED). Nothing was sent to the external provider. "
                    "Answered locally inside the sealed boundary instead.\n\n"
                    f"{fallback.get('output', '')}"
                ),
                "evidence": fallback.get("evidence", []),
                "external_info": None,
                "fell_back_local": True,
                "wire_dlp": dlp_summary,
                "reason_codes": ["WIRE_DLP_BLOCKED"],
            }

        build, headers = builder(verdict.safe_text)
        try:
            data = self._send_wire(
                build=build,
                headers=headers,
                purpose=f"sealed-relay-{provider}",
                pinned_host=host,
                allow_loopback_override=(
                    provider == "openai" and settings.TEE_OPENAI_BASE_URL.startswith("http://127.0.0.1")
                ),
            )
            raw_answer = (
                self._parse_openai_response(data) if provider == "openai" else self._parse_gemini_response(data)
            )
            if not raw_answer:
                raw_answer = f"(The {provider} provider returned an empty response.)"
            # Put the real values back INSIDE the boundary; the vault never left.
            answer = pseudonymization_vault.rehydrate(raw_answer, verdict.vault) if verdict.vault else raw_answer
            report = verdict.report or {}
            return {
                "output": answer,
                "evidence": okf_evidence,
                "external_info": {
                    "external_llm_used": True,
                    "provider": provider,
                    "contacted_host": host,
                    "sealed_relay": True,
                    "pseudonymized": True,
                    "entities_vaulted": int(report.get("entities_vaulted", 0)),
                    "entities_by_type": report.get("by_type", {}),
                    "sensitive_values_sent": 0,
                    "vault_left_boundary": False,
                    "wire_dlp": dlp_summary,
                    # Sealed RAG: how much private knowledge grounded this answer
                    # (the snippets themselves went through vault + wire DLP).
                    "okf_grounding": {
                        "enabled": bool(settings.TEE_RELAY_OKF_GROUNDING),
                        "docs_used": len(okf_evidence),
                    },
                    # The EXACT user-content text the provider received — safe to
                    # display by construction (it is what already left). Returned
                    # to the caller only; never logged or persisted.
                    "wire_preview": verdict.safe_text[:4000],
                },
                "wire_dlp": dlp_summary,
            }
        except Exception as exc:
            fallback = self._run_open_local(prompt)
            return {
                "output": (
                    f"Sealed Relay call to '{provider}' failed inside the boundary: {exc}\n\n"
                    "Answered locally inside the sealed boundary.\n\n"
                    f"{fallback.get('output', '')}"
                ),
                "evidence": fallback.get("evidence", []),
                "external_info": None,
                "fell_back_local": True,
                "wire_dlp": dlp_summary,
            }

    def _confidential_key(self) -> Optional[bytes]:
        """
        Obtain the envelope key via the policy-bound key broker. In production the
        broker (KMS/HSM) releases this key ONLY to a valid enclave attestation, so
        the model host can decrypt the prompt only inside the hardware TEE.
        """
        result = key_broker.release_key(
            attestation_context=trusted_execution_runtime._attestation_context(),
            require_fresh=False,
        )
        if not result.ok or len(result.key) != 32:
            return None
        return result.key

    def _call_confidential(self, prompt: str) -> Dict[str, Any]:
        """
        Confidential inference: envelope-encrypt the prompt, send ONLY ciphertext
        to an attested enclave running an open LLM, and decrypt the reply. The
        model host never sees plaintext, so data cannot be collected even during
        inference.
        """
        if AESGCM is None:
            raise RuntimeError("cryptography AESGCM unavailable; cannot do confidential inference.")
        if not settings.TEE_CONFIDENTIAL_INFERENCE_ENABLED:
            raise RuntimeError("confidential inference is disabled (AEGIS_TEE_CONFIDENTIAL_INFERENCE_ENABLED=false).")

        # Fail-closed: never send anything unless the enclave attestation is valid.
        if settings.TEE_CONFIDENTIAL_INFERENCE_REQUIRE_ATTESTATION and not self._attestation_ready():
            raise RuntimeError("enclave attestation is required and not valid; refusing to send.")

        # PrivateLLM-style CPU+GPU split: if a GPU TEE is required, the prompt is
        # only decrypted inside the GPU enclave, so refuse unless it attests.
        if not gpu_gate_ok():
            raise RuntimeError("GPU TEE attestation is required and not valid; refusing to send.")

        key = self._confidential_key()
        if key is None:
            raise RuntimeError("policy-bound key release failed; cannot seal the prompt.")

        url = settings.TEE_CONFIDENTIAL_INFERENCE_ENDPOINT
        # Egress guard: allowed only if the endpoint is loopback (local enclave)
        # or an explicitly allowlisted private/attested host.
        decision = evaluate_egress(url, purpose="confidential-inference")
        if not decision.allowed:
            raise RuntimeError(f"confidential inference egress blocked: {decision.reason}")

        aesgcm = AESGCM(key)
        key_id = settings.TEE_SEAL_KEY_ID
        aad = f"{settings.TEE_INTERFACE_ID}:confidential-inference:{key_id}".encode("utf-8")

        req_nonce = secrets.token_bytes(12)
        plaintext = json.dumps({"prompt": prompt, "model": settings.TEE_CONFIDENTIAL_INFERENCE_MODEL}).encode("utf-8")
        ciphertext = aesgcm.encrypt(req_nonce, plaintext, aad)

        wire = {
            "alg": "AES-256-GCM",
            "key_id": key_id,
            "interface_id": settings.TEE_INTERFACE_ID,
            "aad": aad.decode("utf-8"),
            "nonce_b64": base64.urlsafe_b64encode(req_nonce).decode("utf-8"),
            "ciphertext_b64": base64.urlsafe_b64encode(ciphertext).decode("utf-8"),
        }
        request = urllib.request.Request(
            url=url,
            data=json.dumps(wire).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=settings.TEE_CONFIDENTIAL_INFERENCE_TIMEOUT_SECONDS) as resp:
            reply = json.loads(resp.read().decode("utf-8"))

        # Unseal the enclave's response.
        resp_nonce = base64.urlsafe_b64decode(reply["nonce_b64"])
        resp_ct = base64.urlsafe_b64decode(reply["ciphertext_b64"])
        resp_aad = reply.get("aad", aad.decode("utf-8")).encode("utf-8")
        answer_bytes = aesgcm.decrypt(resp_nonce, resp_ct, resp_aad)
        answer = json.loads(answer_bytes.decode("utf-8")).get("answer", "")

        att = trusted_execution_runtime._attestation_context()
        return {
            "answer": str(answer).strip(),
            "confidential_info": {
                "provider": "confidential",
                "wire_ciphertext_only": True,
                "alg": "AES-256-GCM",
                "attestation_verified": self._attestation_ready(),
                "attestation_provider": att.get("provider", settings.TEE_PROVIDER),
                "measurement": att.get("measurement", ""),
                "key_release_source": settings.TEE_KEY_RELEASE_PROVIDER,
                "endpoint_host": decision.details.get("host", ""),
                "gpu_attestation_required": bool(settings.TEE_REQUIRE_GPU_ATTESTATION),
                "gpu_attestation_verified": gpu_gate_ok(),
            },
        }

    def _run_open(self, prompt: str, provider: str, sensitive_terms: Optional[List[str]] = None) -> Dict[str, Any]:
        """
        Answer anything. Uses a cloud provider only when configured + opted-in;
        otherwise a local model, otherwise local retrieval synthesis. Returns an
        `external_info` dict so the isolation proof can report the truth.
        """
        if not settings.TEE_OPEN_MODE_ENABLED:
            return {"output": "Open mode is disabled by policy (AEGIS_TEE_OPEN_MODE_ENABLED=false).",
                    "evidence": [], "external_info": None}

        provider = self._resolve_open_provider(provider)
        cloud_gate = self._cloud_gate_status()
        cloud_ok = bool(cloud_gate.get("allowed", False))

        # Sealed Relay: answer ANY prompt through the external provider while
        # only vault placeholders can be on the (DLP-verified) wire. Because no
        # sensitive value can leave, the relay is permitted even when the raw
        # data-egress locks (TEE_NO_EXTERNAL_DATA_EGRESS / TEE_OPEN_ALLOW_EXTERNAL)
        # keep plaintext egress disabled. Attestation gates still fail closed.
        if provider in ("openai", "gemini") and self._relay_supported(provider):
            relay_gate = self._relay_gate_status()
            if relay_gate.get("allowed", False):
                return self._run_sealed_relay(prompt, provider, sensitive_terms=sensitive_terms)
            fallback = self._run_open_local(prompt)
            reason_text = ", ".join(relay_gate.get("reason_codes", [])) or "RELAY_GATE_BLOCKED"
            return {
                "output": (
                    f"Sealed Relay to '{provider}' is blocked by TEE attestation guardrails ({reason_text}). "
                    "Nothing was sent outside the boundary. Answered locally instead.\n\n"
                    f"{fallback.get('output', '')}"
                ),
                "evidence": fallback.get("evidence", []),
                "external_info": None,
                "fell_back_local": True,
                "cloud_gate": relay_gate,
            }

        # Hard privacy lock: never send prompt data to third-party providers.
        if provider in ("openai", "gemini") and settings.TEE_NO_EXTERNAL_DATA_EGRESS:
            fallback = self._run_open_local(prompt)
            return {
                "output": (
                    "External providers are locked by privacy policy (EXTERNAL_DATA_EGRESS_LOCKED). "
                    "No prompt data was sent outside AEGIS.\n\n"
                    f"{fallback.get('output', '')}"
                ),
                "evidence": fallback.get("evidence", []),
                "external_info": None,
                "fell_back_local": True,
                "cloud_gate": cloud_gate,
            }

        # Confidential inference: LLM inside an attested enclave. Plaintext never
        # leaves; only AES-256-GCM ciphertext transits the wire.
        if provider == "confidential":
            try:
                res = self._call_confidential(prompt)
                return {
                    "output": res["answer"] or "(enclave returned an empty response.)",
                    "evidence": [],
                    "external_info": {
                        "external_llm_used": True,
                        "confidential": True,
                        "provider": "confidential",
                        **res["confidential_info"],
                    },
                }
            except Exception as exc:
                return {
                    "output": f"Confidential inference unavailable: {exc}",
                    "evidence": [],
                    "external_info": None,
                }

        # Cloud path via the Pseudonymization Vault: sensitive values are swapped
        # for stable tokens INSIDE the boundary; only the pseudonymized prompt
        # leaves; the vault (token -> real value) never does; the answer is
        # re-hydrated locally so the user still gets a correct, complete solution.
        if provider in ("openai", "gemini"):
            key = settings.TEE_OPENAI_API_KEY if provider == "openai" else settings.TEE_GEMINI_API_KEY
            host = _OPENAI_HOST if provider == "openai" else _GEMINI_HOST
            if not cloud_ok:
                fallback = self._run_open_local(prompt)
                reason_text = ", ".join(cloud_gate.get("reason_codes", [])) or "OPEN_CLOUD_GATE_BLOCKED"
                return {
                    "output": (
                        f"Cloud provider '{provider}' is blocked by TEE guardrails ({reason_text}). "
                        f"Answered locally inside the sealed boundary.\n\n"
                        f"{fallback.get('output', '')}"
                    ),
                    "evidence": fallback.get("evidence", []),
                    "external_info": None,
                    "fell_back_local": True,
                    "cloud_gate": cloud_gate,
                }
            if not key:
                fallback = self._run_open_local(prompt)
                return {
                    "output": (
                        f"No API key configured for '{provider}'. Answered locally inside the sealed boundary.\n\n"
                        f"{fallback.get('output', '')}"
                    ),
                    "evidence": fallback.get("evidence", []),
                    "external_info": None,
                    "fell_back_local": True,
                }

            # Pseudonymize (default on). The vault stays in this function scope
            # and is discarded when it returns — it is never sent or logged.
            if settings.TEE_OPEN_REDACT:
                vaulted = pseudonymization_vault.pseudonymize(prompt, custom_terms=sensitive_terms or [])
                safe_prompt = vaulted.safe_text
                vault = vaulted.vault
                report = vaulted.report()
            else:
                safe_prompt, vault, report = prompt, {}, {"entities_vaulted": 0, "by_type": {}, "tokens": []}

            try:
                raw_answer = self._call_openai(safe_prompt) if provider == "openai" else self._call_gemini(safe_prompt)
                if not raw_answer:
                    raw_answer = f"(The {provider} provider returned an empty response.)"
                # Put the real values back locally.
                answer = pseudonymization_vault.rehydrate(raw_answer, vault) if vault else raw_answer
                return {
                    "output": answer,
                    "evidence": [],
                    "external_info": {
                        "external_llm_used": True,
                        "provider": provider,
                        "contacted_host": host,
                        "pseudonymized": bool(settings.TEE_OPEN_REDACT),
                        "entities_vaulted": report["entities_vaulted"],
                        "entities_by_type": report["by_type"],
                        "sensitive_values_sent": 0 if settings.TEE_OPEN_REDACT else report["entities_vaulted"],
                        "vault_left_boundary": False,
                        "wire_preview": safe_prompt[:4000],
                    },
                }
            except Exception as exc:
                fallback = self._run_open_local(prompt)
                return {
                    "output": (
                        f"Cloud provider '{provider}' call failed inside the boundary: {exc}\n\n"
                        f"Answered locally inside the sealed boundary.\n\n"
                        f"{fallback.get('output', '')}"
                    ),
                    "evidence": fallback.get("evidence", []),
                    "external_info": None,
                    "fell_back_local": True,
                }

        # Local path (sealed): try a local in-boundary model, else retrieval synth.
        return self._run_open_local(prompt)

    # -- public API ----------------------------------------------------------

    # -- OKF policy gate (signed policy governs the prompt) ------------------

    def _okf_policy_context(self, environment: str) -> Dict[str, Any]:
        """
        Load the SIGNED OKF policy context (policy_constraint + approval_matrix)
        for this environment. Returns {"ready": False, ...} on any failure so the
        gate can apply its failsafe rather than throwing.
        """
        try:
            ctx = self._local_engine().get_okf_policy_context(environment)
            return ctx if isinstance(ctx, dict) else {"ready": False, "errors": ["bad policy context"]}
        except Exception as exc:  # pragma: no cover - defensive
            return {"ready": False, "errors": [f"policy context unavailable: {exc}"]}

    def _okf_policy_gate(
        self, *, prompt: str, mode: str, provider: str, environment: str, is_external: bool
    ) -> Dict[str, Any]:
        """
        Evaluate the prompt against the signed OKF policy BEFORE it runs.

        Rules (all driven by the signed policy frontmatter, so an org tightens
        governance by editing signed OKF, not code):
          • sandbox_deny_terms    -> DENY if the prompt contains a forbidden topic
          • sandbox_consent_terms -> CONSENT_NEEDED if the prompt matches
          • sandbox_external_restricted (allow|consent|deny, default allow) ->
              when restricted data (PII/secrets) targets an EXTERNAL provider,
              require a human ack (consent) or forbid it (deny) even though the
              Sealed Relay would pseudonymize it. Default 'allow' keeps the
              sealed-relay UX unchanged until a policy opts in.
          • failsafe: if enforcement is on and policy can't load -> DENY in prod.

        Returns {decision, reason_codes, proof} where decision ∈
        PERMIT | CONSENT_NEEDED | DENY.
        """
        proof: Dict[str, Any] = {
            "enforced": bool(settings.TEE_OKF_POLICY_ENFORCED),
            "ready": False,
            "decision": "PERMIT",
            "reason_codes": [],
            "policy_documents": [],
        }
        if not settings.TEE_OKF_POLICY_ENFORCED:
            return {"decision": "PERMIT", "reason_codes": [], "proof": proof}

        ctx = self._okf_policy_context(environment)
        proof["ready"] = bool(ctx.get("ready"))
        # Record which SIGNED docs governed this decision (id/signer/key_id).
        docs = ctx.get("policy_documents") or []
        proof["policy_documents"] = [
            {"id": d.get("id"), "signer": d.get("signer"), "key_id": d.get("key_id")}
            for d in docs
            if isinstance(d, dict)
        ]

        if not ctx.get("ready"):
            if settings.TEE_OKF_POLICY_FAIL_CLOSED:
                proof["decision"] = "DENY"
                proof["reason_codes"] = ["OKF_POLICY_UNAVAILABLE_FAILCLOSED"]
                return {"decision": "DENY", "reason_codes": proof["reason_codes"], "proof": proof}
            # Dev fail-open: nothing to enforce, behave exactly as before.
            return {"decision": "PERMIT", "reason_codes": [], "proof": proof}

        text = (prompt or "").lower()
        deny_terms = [str(t).strip().lower() for t in ctx.get("sandbox_deny_terms", []) if str(t).strip()]
        consent_terms = [str(t).strip().lower() for t in ctx.get("sandbox_consent_terms", []) if str(t).strip()]
        external_restricted = str(ctx.get("sandbox_external_restricted", "allow")).strip().lower()
        if external_restricted not in {"allow", "consent", "deny"}:
            external_restricted = "allow"

        reason_codes: List[str] = []

        # 1) Hard-deny topics (signed policy forbids them in the sandbox).
        hit_deny = next((t for t in deny_terms if t and t in text), "")
        if hit_deny:
            proof["decision"] = "DENY"
            proof["reason_codes"] = [f"OKF_POLICY_PROMPT_DENIED: topic '{hit_deny}' is denied by signed policy."]
            return {"decision": "DENY", "reason_codes": proof["reason_codes"], "proof": proof}

        # 2) Restricted data heading to an external provider.
        if is_external and external_restricted in {"consent", "deny"}:
            found = pseudonymization_vault.scan(
                prompt,
                custom_terms=self._merged_sensitive_terms(None),
                internal_domains=settings.TEE_INTERNAL_DOMAINS,
            )
            if found:
                if external_restricted == "deny":
                    proof["decision"] = "DENY"
                    proof["reason_codes"] = [
                        "OKF_POLICY_RESTRICTED_DATA_EXTERNAL_DENIED: signed policy forbids restricted "
                        "data reaching an external provider (answered locally)."
                    ]
                    return {"decision": "DENY", "reason_codes": proof["reason_codes"], "proof": proof}
                reason_codes.append(
                    "OKF_POLICY_RESTRICTED_DATA_EXTERNAL_CONSENT: signed policy requires human approval "
                    "before restricted data is sent (sealed) to an external provider."
                )

        # 3) Consent topics.
        hit_consent = next((t for t in consent_terms if t and t in text), "")
        if hit_consent:
            reason_codes.append(
                f"OKF_POLICY_PROMPT_CONSENT: topic '{hit_consent}' requires approval by signed policy."
            )

        if reason_codes:
            proof["decision"] = "CONSENT_NEEDED"
            proof["reason_codes"] = reason_codes
            return {"decision": "CONSENT_NEEDED", "reason_codes": reason_codes, "proof": proof}

        proof["decision"] = "PERMIT"
        return {"decision": "PERMIT", "reason_codes": [], "proof": proof}

    def run(
        self,
        *,
        mode: str,
        prompt: str,
        owner: str,
        environment: str = "production",
        provider: str = "",
        sensitive_terms: Optional[List[str]] = None,
        approval_id: str = "",
    ) -> Dict[str, Any]:
        mode = (mode or "prompt").strip().lower()
        prompt = (prompt or "").strip()
        if not prompt:
            raise ValueError("prompt must not be empty.")
        if len(prompt) > self.MAX_PROMPT_CHARS:
            raise ValueError(f"prompt exceeds {self.MAX_PROMPT_CHARS} character limit.")

        # Fail-closed if TEE is enforced and the boundary is not healthy.
        gate = trusted_execution_runtime.evaluate_gate(
            environment=environment, metadata={"surface": "confidential_sandbox"}
        )
        if gate.decision == "DENY":
            return {
                "status": "denied",
                "mode": mode,
                "reason_codes": gate.reason_codes,
                "isolation_proof": self._isolation_proof(environment=environment),
            }

        provider_resolved = self._resolve_open_provider(provider) if mode == "open" else "local"
        consent_provider = provider_resolved
        relay_active = False
        cloud_reachable = False
        if mode == "open" and provider_resolved in {"openai", "gemini"}:
            relay_active = self._relay_active(provider_resolved)
            cloud_gate = self._cloud_gate_status()
            cloud_reachable = bool(cloud_gate.get("allowed", False))
            # If neither the sealed relay nor raw cloud egress can run, this
            # request will execute locally, so don't trigger cloud-egress-only
            # consent prompts.
            if not relay_active and not cloud_reachable:
                consent_provider = "local"

        # OKF policy gate: the SIGNED policy governs the prompt before it runs.
        is_external = bool(
            mode == "open" and provider_resolved in {"openai", "gemini"} and (relay_active or cloud_reachable)
        )
        policy_gate = self._okf_policy_gate(
            prompt=prompt, mode=mode, provider=provider_resolved,
            environment=environment, is_external=is_external,
        )
        if policy_gate["decision"] == "DENY":
            proof = self._isolation_proof(environment=environment)
            proof["okf_policy"] = policy_gate["proof"]
            try:
                append_event(
                    agent_id="ConfidentialSandbox",
                    event_type="TEE_SANDBOX_OKF_POLICY_DENY",
                    details={
                        "owner": owner, "mode": mode, "environment": environment,
                        "prompt_sha256": _sha256(prompt),
                        "reason_codes": policy_gate["reason_codes"],
                        "policy_documents": [d.get("id") for d in policy_gate["proof"].get("policy_documents", [])],
                    },
                )
            except Exception:
                pass
            return {
                "status": "denied",
                "mode": mode,
                "reason_codes": policy_gate["reason_codes"],
                "isolation_proof": proof,
                "okf_policy": policy_gate["proof"],
            }
        policy_consent_reasons: List[str] = (
            policy_gate["reason_codes"] if policy_gate["decision"] == "CONSENT_NEEDED" else []
        )

        needs_consent, consent_reasons, transfer_preview = self._requires_user_consent(
            mode=mode,
            prompt=prompt,
            provider=consent_provider,
            relay_active=relay_active,
        )
        # Union the signed-policy consent reasons into the same approval flow.
        if policy_consent_reasons:
            needs_consent = True
            consent_reasons = list(consent_reasons) + policy_consent_reasons
            transfer_preview["okf_policy_consent"] = True
        if needs_consent:
            with self._lock:
                self._cleanup()
                provided_id = (approval_id or "").strip()
                pending = self._pending_approvals.get(provided_id) if provided_id else None
                if (
                    not pending
                    or pending.owner != owner
                    or pending.prompt_sha256 != _sha256(prompt)
                    or pending.mode != mode
                    or pending.provider != provider_resolved
                    or pending.status != "approved"
                    or pending.expires_epoch <= int(time.time())
                ):
                    pending = self._create_pending_approval(
                        owner=owner,
                        mode=mode,
                        provider=provider_resolved,
                        environment=environment,
                        prompt=prompt,
                        reason_codes=consent_reasons,
                    )
                    try:
                        append_event(
                            agent_id="ConfidentialSandbox",
                            event_type="TEE_SANDBOX_APPROVAL_REQUIRED",
                            details={
                                "approval_id": pending.approval_id,
                                "owner": owner,
                                "mode": mode,
                                "provider": provider_resolved,
                                "reason_codes": consent_reasons,
                                "prompt_sha256": _sha256(prompt),
                            },
                        )
                    except Exception:
                        pass
                    consent_proof = self._isolation_proof(environment=environment)
                    consent_proof["okf_policy"] = policy_gate["proof"]
                    return {
                        "status": "consent_needed",
                        "mode": mode,
                        "approval_id": pending.approval_id,
                        "expires_at_epoch": pending.expires_epoch,
                        "reason_codes": consent_reasons,
                        "transfer_preview": transfer_preview,
                        "isolation_proof": consent_proof,
                        "okf_policy": policy_gate["proof"],
                        "message": "Sandbox execution paused. Approve or deny this OKF/data-boundary risk.",
                    }
                # One-time use: consume approved token immediately.
                pending.status = "consumed"

        external_info: Optional[Dict[str, Any]] = None
        if mode == "search":
            result = self._run_search(prompt)
        elif mode == "compute":
            result = self._run_compute(prompt)
        elif mode == "open":
            result = self._run_open(prompt, provider, sensitive_terms=sensitive_terms)
            external_info = result.get("external_info")
        else:
            mode = "prompt"
            result = self._run_prompt(prompt)

        output = (result.get("output", "") or "")[: self.MAX_OUTPUT_CHARS]
        proof = self._isolation_proof(environment=environment, external=external_info)
        # Show that the signed OKF policy governed (and permitted) this run.
        proof["okf_policy"] = policy_gate["proof"]

        now = int(time.time())
        session_id = "tee-" + secrets.token_urlsafe(16)
        receipt = {
            "session_id": session_id,
            "mode": mode,
            "created_at_epoch": now,
            "prompt_sha256": _sha256(prompt),
            "output_sha256": _sha256(output),
            "prompt_chars": len(prompt),
            "output_chars": len(output),
            "isolation_proof": proof,
        }

        with self._lock:
            self._cleanup()
            self._sessions[session_id] = _Session(
                session_id=session_id,
                created_epoch=now,
                expires_epoch=now + self.SESSION_TTL_SECONDS,
                owner=owner,
                mode=mode,
                prompt=prompt,
                output=output,
                receipt=receipt,
            )

        # Content-FREE audit record: proves the event without leaking words.
        try:
            append_event(
                agent_id="ConfidentialSandbox",
                event_type="TEE_CONFIDENTIAL_COMPUTE",
                details={
                    "session_id": session_id,
                    "mode": mode,
                    "owner": owner,
                    "prompt_sha256": receipt["prompt_sha256"],
                    "output_sha256": receipt["output_sha256"],
                    "prompt_chars": receipt["prompt_chars"],
                    "output_chars": receipt["output_chars"],
                    # Honest metadata (never content): records IF/WHERE data left.
                    "data_left_boundary": bool(proof["data_left_boundary"]),
                    "sensitive_data_left_boundary": bool(proof.get("sensitive_data_left_boundary", False)),
                    "external_llm_used": bool(proof["external_llm_used"]),
                    "external_provider": (external_info or {}).get("provider", "none"),
                    "sealed_relay": bool((external_info or {}).get("sealed_relay", False)),
                    "wire_dlp_verdict": ((external_info or {}).get("wire_dlp") or {}).get("verdict", "n/a"),
                    "entities_vaulted": (external_info or {}).get("entities_vaulted", 0),
                    "sensitive_values_sent": (external_info or {}).get("sensitive_values_sent", 0),
                    "cloud_platform_calls": proof["cloud_platform_calls"],
                    "external_egress_blocked": proof["external_egress_blocked"],
                    "tee_decision": proof["tee"]["decision"],
                    "okf_policy_ready": bool(policy_gate["proof"].get("ready")),
                    "okf_policy_decision": policy_gate["proof"].get("decision", "PERMIT"),
                },
            )
        except Exception:
            # Auditing must never surface prompt content on failure.
            pass

        return {
            "status": "ok",
            "session_id": session_id,
            "mode": mode,
            "output": output,
            "evidence": result.get("evidence", []),
            "receipt": receipt,
            "isolation_proof": proof,
        }

    def open_mode_capability(self) -> Dict[str, Any]:
        """Capability summary for UI/provider selector, with real gate reasons."""
        cloud_gate = self._cloud_gate_status()
        cloud_reasons = list(cloud_gate.get("reason_codes", []))
        relay_gate = self._relay_gate_status()
        relay_on = bool(settings.TEE_SEALED_RELAY and settings.TEE_WIRE_DLP and settings.TEE_OPEN_MODE_ENABLED)

        # Under the Sealed Relay the raw-egress locks no longer decide provider
        # availability — only attestation gates and a configured key do.
        base_reasons = list(relay_gate.get("reason_codes", [])) if relay_on else cloud_reasons
        openai_reasons = list(base_reasons)
        gemini_reasons = list(base_reasons)
        if not settings.TEE_OPENAI_API_KEY:
            openai_reasons.append("OPENAI_API_KEY_MISSING")
        if not settings.TEE_GEMINI_API_KEY:
            gemini_reasons.append("GEMINI_API_KEY_MISSING")

        confidential_reasons: List[str] = []
        if not settings.TEE_CONFIDENTIAL_INFERENCE_ENABLED:
            confidential_reasons.append("CONFIDENTIAL_INFERENCE_DISABLED")
        if settings.TEE_CONFIDENTIAL_INFERENCE_REQUIRE_ATTESTATION and not self._attestation_ready():
            confidential_reasons.append("CONFIDENTIAL_ATTESTATION_INVALID")
        if settings.TEE_REQUIRE_GPU_ATTESTATION and not gpu_gate_ok():
            confidential_reasons.append("CONFIDENTIAL_GPU_ATTESTATION_INVALID")
        if settings.TEE_SEAL_PAYLOADS and not trusted_execution_runtime.sealing_ready():
            confidential_reasons.append("CONFIDENTIAL_KEY_RELEASE_UNAVAILABLE")

        return {
            "open_mode_enabled": settings.TEE_OPEN_MODE_ENABLED,
            "cloud_egress_enabled": bool(cloud_gate.get("allowed", False)),
            "cloud_gate": cloud_gate,
            "redaction_enabled": settings.TEE_OPEN_REDACT,
            "sealed_relay": {
                "enabled": relay_on,
                "wire_dlp": settings.TEE_WIRE_DLP,
                "max_seal_passes": settings.TEE_WIRE_DLP_MAX_PASSES,
                "gate": relay_gate,
                "sensitive_terms_configured": len(settings.TEE_SENSITIVE_TERMS),
                "note": (
                    "External providers answer any prompt, but only vault placeholders can be on "
                    "the wire (DLP-verified before send); answers are re-hydrated locally. A wire "
                    "that cannot be proven clean is never sent — the answer falls back local."
                ),
            },
            "default_provider": settings.TEE_OPEN_DEFAULT_PROVIDER,
            "providers": {
                "local": {
                    "available": True,
                    "sealed": True,
                    "reason_codes": [],
                    "note": "In-boundary. Data never leaves.",
                },
                "openai": {
                    "available": len(openai_reasons) == 0,
                    "configured": bool(settings.TEE_OPENAI_API_KEY),
                    "sealed": relay_on,
                    "model": settings.TEE_OPENAI_MODEL,
                    "reason_codes": openai_reasons,
                    "note": (
                        "Sealed Relay to api.openai.com: only vault placeholders leave; wire "
                        "DLP-verified; answers re-hydrated locally."
                        if relay_on
                        else "Prompt leaves the boundary to api.openai.com (redacted)."
                    ),
                },
                "gemini": {
                    "available": len(gemini_reasons) == 0,
                    "configured": bool(settings.TEE_GEMINI_API_KEY),
                    "sealed": relay_on,
                    "model": settings.TEE_GEMINI_MODEL,
                    "reason_codes": gemini_reasons,
                    "note": (
                        "Sealed Relay to generativelanguage.googleapis.com: only vault placeholders "
                        "leave; wire DLP-verified; answers re-hydrated locally."
                        if relay_on
                        else "Prompt leaves the boundary to generativelanguage.googleapis.com (redacted)."
                    ),
                },
                "confidential": {
                    "available": len(confidential_reasons) == 0,
                    "configured": bool(settings.TEE_CONFIDENTIAL_INFERENCE_ENABLED),
                    "sealed": True,
                    "model": settings.TEE_CONFIDENTIAL_INFERENCE_MODEL,
                    "reason_codes": confidential_reasons,
                    "note": (
                        "Encrypted inference in an attested enclave. Only ciphertext leaves; "
                        "plaintext never does."
                    ),
                },
            },
        }

    def get_receipt(self, session_id: str, owner: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            self._cleanup()
            s = self._sessions.get(session_id)
            if not s or s.owner != owner:
                return None
            return dict(s.receipt)

    def purge(self, owner: str) -> int:
        """Explicitly wipe this owner's in-memory sessions (content included)."""
        with self._lock:
            to_drop = [sid for sid, s in self._sessions.items() if s.owner == owner]
            for sid in to_drop:
                self._sessions.pop(sid, None)
            return len(to_drop)

    def review_approval(self, *, approval_id: str, owner: str, approved: bool) -> Dict[str, Any]:
        with self._lock:
            self._cleanup()
            pending = self._pending_approvals.get((approval_id or "").strip())
            if not pending or pending.owner != owner:
                return {"status": "not_found"}
            if pending.expires_epoch <= int(time.time()):
                pending.status = "consumed"
                return {"status": "expired", "approval_id": pending.approval_id}
            if pending.status in {"consumed"}:
                return {"status": "already_consumed", "approval_id": pending.approval_id}
            if pending.status in {"approved", "denied"}:
                return {
                    "status": pending.status,
                    "approval_id": pending.approval_id,
                    "expires_at_epoch": pending.expires_epoch,
                    "reason_codes": list(pending.reason_codes),
                }

            pending.status = "approved" if approved else "denied"
            if not approved:
                pending.status = "consumed"
            response = {
                "status": "approved" if approved else "denied",
                "approval_id": pending.approval_id,
                "expires_at_epoch": pending.expires_epoch,
                "reason_codes": list(pending.reason_codes),
            }
        try:
            append_event(
                agent_id="ConfidentialSandbox",
                event_type="TEE_SANDBOX_APPROVAL_REVIEWED",
                details={
                    "approval_id": approval_id,
                    "owner": owner,
                    "approved": bool(approved),
                    "reason_codes": response.get("reason_codes", []),
                },
            )
        except Exception:
            pass
        return response

    def list_pending_approvals(self, *, owner: str) -> List[Dict[str, Any]]:
        with self._lock:
            self._cleanup()
            items = [
                p
                for p in self._pending_approvals.values()
                if p.owner == owner and p.status == "pending"
            ]
            items.sort(key=lambda x: x.created_epoch, reverse=True)
            return [
                {
                    "approval_id": p.approval_id,
                    "mode": p.mode,
                    "provider": p.provider,
                    "environment": p.environment,
                    "reason_codes": list(p.reason_codes),
                    "created_at_epoch": p.created_epoch,
                    "expires_at_epoch": p.expires_epoch,
                }
                for p in items
            ]

    def history(self, *, owner: str, limit: int = 20) -> List[Dict[str, Any]]:
        with self._lock:
            self._cleanup()
            sessions = [s for s in self._sessions.values() if s.owner == owner]
            sessions.sort(key=lambda s: s.created_epoch, reverse=True)
            out: List[Dict[str, Any]] = []
            for s in sessions[: max(1, min(100, int(limit or 20)))]:
                proof = (s.receipt or {}).get("isolation_proof", {})
                out.append(
                    {
                        "session_id": s.session_id,
                        "mode": s.mode,
                        "created_at_epoch": s.created_epoch,
                        "expires_at_epoch": s.expires_epoch,
                        "prompt_preview": (s.prompt or "").strip()[:120],
                        "output_preview": (s.output or "").strip()[:180],
                        "output_chars": len(s.output or ""),
                        "data_left_boundary": bool(proof.get("data_left_boundary", False)),
                        "sensitive_data_left_boundary": bool(proof.get("sensitive_data_left_boundary", False)),
                        "external_llm_used": bool(proof.get("external_llm_used", False)),
                        "inference_location": str(proof.get("inference_location", "unknown")),
                        "external_provider": str((proof.get("external", {}) or {}).get("provider", "none")),
                        "cloud_platform_calls": int(proof.get("cloud_platform_calls", 0)),
                    }
                )
            return out

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            self._cleanup()
            return {
                "active_sessions": len(self._sessions),
                "max_sessions": self.MAX_SESSIONS,
                "session_ttl_seconds": self.SESSION_TTL_SECONDS,
                "approval_ttl_seconds": self.APPROVAL_TTL_SECONDS,
                "pending_approvals": len([p for p in self._pending_approvals.values() if p.status == "pending"]),
                "storage": "ephemeral_memory_only",
            }


def _safe_eval(expression: str) -> float:
    """
    Evaluate a pure arithmetic expression with no names, calls, or attribute
    access. Anything outside numbers and + - * / // % ** () is rejected.
    """
    node = ast.parse(expression, mode="eval")

    def _eval(n: ast.AST) -> float:
        if isinstance(n, ast.Expression):
            return _eval(n.body)
        if isinstance(n, ast.Constant):
            if isinstance(n.value, (int, float)) and not isinstance(n.value, bool):
                return n.value
            raise ValueError("only numeric constants are allowed")
        if isinstance(n, ast.BinOp) and type(n.op) in _SAFE_BINARY_OPS:
            return _SAFE_BINARY_OPS[type(n.op)](_eval(n.left), _eval(n.right))
        if isinstance(n, ast.UnaryOp) and type(n.op) in _SAFE_UNARY_OPS:
            return _SAFE_UNARY_OPS[type(n.op)](_eval(n.operand))
        raise ValueError("unsupported expression element")

    return _eval(node)


confidential_sandbox = ConfidentialSandbox()

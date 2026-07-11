"""
Pseudonymization Vault — turn sensitive data into safe intelligence.

The problem: to get a correct answer from OpenAI/Gemini, their model must
process the *meaning* of the prompt — so something has to go out. What must NOT
go out is the sensitive data itself.

The vault solves this by substitution, entirely inside the TEE:

  1. Detect sensitive entities (emails, phones, cards, SSNs, keys, tokens, IPs,
     Aadhaar/PAN/GSTIN, ARNs, UUIDs, MACs, internal hostnames, secret k=v...).
  2. Replace each UNIQUE value with a stable, typed placeholder — the same value
     always maps to the same token, so the model can still reason about
     relationships (e.g. "[EMAIL_1] and [EMAIL_1] are the same person").
  3. Only the pseudonymized text leaves. The mapping (token -> real value) is the
     "vault"; it NEVER leaves the boundary and is never logged.
  4. The provider answers using placeholders; AEGIS re-hydrates the answer
     locally, so the user gets a correct, complete solution.

Design choices:
  - We vault *identifiers* (things that name a person/secret/asset), not
    arbitrary numbers, so the model can still compute on non-identifying values
    (e.g. "15% of $1200" stays intact and computable).
  - Order matters: the most specific / structural patterns run first so a key or
    JWT isn't half-eaten by a looser pattern.
  - No ML/NER here — pattern-based detection is deterministic and auditable.
    Free-text names need a local NER model (a documented future seam), so callers
    may pass `custom_terms` for names/codenames they want vaulted explicitly.
  - Multi-pass safe: `seed=` continues an existing vault so a second sealing
    pass (e.g. the wire-level DLP backstop) never re-issues a colliding token.
"""

import re
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Tuple


@dataclass
class _PatternSpec:
    etype: str
    pattern: "re.Pattern"
    # Which regex group holds the sensitive VALUE (0 = whole match). When a
    # non-zero group is used, `keep_groups` are re-emitted verbatim before the
    # token so surrounding context (e.g. "password: ") stays readable.
    value_group: int = 0
    keep_groups: Tuple[int, ...] = ()


# Ordered: most specific / highest-risk first.
_ENTITY_PATTERNS: List[_PatternSpec] = [
    _PatternSpec("PRIVATE_KEY", re.compile(r"-----BEGIN[^-]+PRIVATE KEY-----[\s\S]+?-----END[^-]+PRIVATE KEY-----")),
    _PatternSpec("JWT", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{6,}\b")),
    _PatternSpec("OPENAI_KEY", re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}\b")),
    _PatternSpec("AEGIS_KEY", re.compile(r"\baegis_sk_[A-Za-z0-9_\-]{10,}\b")),
    _PatternSpec("AWS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    _PatternSpec("AWS_ARN", re.compile(r"\barn:aws[a-z0-9\-]*:[a-z0-9\-]+:[a-z0-9\-]*:\d{0,12}:[^\s\"'`\]\},]+")),
    _PatternSpec("GOOGLE_KEY", re.compile(r"\bAIza[0-9A-Za-z_\-]{20,}\b")),
    _PatternSpec("BEARER", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{12,}\b")),
    # Generic secret assignments: keep the "password:" context, vault the value.
    _PatternSpec(
        "SECRET",
        re.compile(
            r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?key|auth[_-]?token|client[_-]?secret|token)\b"
            r"(\s*[:=]\s*)"
            r"(?!\[)([^\s\"'\[\],;]{4,})"
        ),
        value_group=3,
        keep_groups=(1, 2),
    ),
    _PatternSpec("EMAIL", re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")),
    # Cards (13-19 digits) run BEFORE Aadhaar so a 16-digit grouped card is not
    # half-eaten as a 4-4-4 Aadhaar. Separators only BETWEEN digits, so a
    # trailing space isn't consumed.
    _PatternSpec("CREDIT_CARD", re.compile(r"\b\d(?:[ -]?\d){12,18}\b")),
    # India Aadhaar: grouped 4-4-4 with separators, so plain 12-digit integers
    # are not eaten. (13+ digit runs were already taken by CREDIT_CARD above.)
    _PatternSpec("AADHAAR", re.compile(r"\b\d{4}[ -]\d{4}[ -]\d{4}\b(?![ -]?\d)")),
    _PatternSpec("SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    # India GSTIN embeds a PAN, so GSTIN must run first.
    _PatternSpec("GSTIN", re.compile(r"\b\d{2}[A-Z]{5}\d{4}[A-Z][0-9A-Z]{3}\b")),
    _PatternSpec("PAN_IN", re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")),
    # MAC before IPv6 (both use ':' separators).
    _PatternSpec("MAC", re.compile(r"\b(?:[0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}\b")),
    _PatternSpec("IPV4", re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")),
    # 4+ hex groups so clock times ("12:30:45") are never matched.
    _PatternSpec("IPV6", re.compile(r"\b(?:[0-9A-Fa-f]{1,4}:){4,7}[0-9A-Fa-f]{1,4}\b")),
    _PatternSpec("UUID", re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")),
    # Group sizes 3-5 cover both "555 123 4567" and India's "98765 43210".
    # Tail lookahead permits a sentence-ending "." but not a decimal ".<digit>".
    _PatternSpec("PHONE", re.compile(r"(?<![\w.])(?:\+?\d{1,3}[ .\-]?)?(?:\(\d{2,4}\)[ .\-]?)?\d{3,5}[ .\-]\d{3,5}(?:[ .\-]\d{3,5})?(?!\w)(?!\.\d)")),
]

# Internal hostname suffixes vaulted by default; callers can extend via
# `internal_domains` (e.g. their own corp domains from config).
_DEFAULT_INTERNAL_SUFFIXES = ("internal", "local", "corp", "lan", "intra", "intranet", "svc", "localdomain")


def _internal_host_pattern(extra_suffixes: Optional[Iterable[str]] = None) -> "re.Pattern":
    suffixes = {re.escape(s) for s in _DEFAULT_INTERNAL_SUFFIXES}
    for s in extra_suffixes or []:
        s = (s or "").strip().lower().lstrip(".")
        if s:
            suffixes.add(re.escape(s))
    alt = "|".join(sorted(suffixes, key=len, reverse=True))
    return re.compile(rf"(?i)\b(?:[a-z0-9](?:[a-z0-9\-]{{0,61}}[a-z0-9])?\.)+(?:{alt})\b")


def _too_short_for_type(etype: str, value: str) -> bool:
    """Skip degenerate matches that would eat ordinary numbers."""
    digits = re.sub(r"\D", "", value)
    if etype == "CREDIT_CARD" and len(digits) < 13:
        return True
    if etype == "PHONE" and len(digits) < 7:
        return True
    return False


@dataclass
class VaultResult:
    safe_text: str                                   # pseudonymized, safe to send out
    vault: Dict[str, str] = field(default_factory=dict)   # token -> original (NEVER leaves)
    counts: Dict[str, int] = field(default_factory=dict)  # type -> number vaulted
    total: int = 0
    # Internal continuation state: original -> token plus per-type counters, so
    # a later pass can extend this vault without token collisions.
    by_original: Dict[str, str] = field(default_factory=dict)
    counters: Dict[str, int] = field(default_factory=dict)

    def report(self) -> Dict[str, object]:
        """Metadata only — types and counts, never the values."""
        return {"entities_vaulted": self.total, "by_type": dict(self.counts), "tokens": sorted(self.vault.keys())}


class PseudonymizationVault:
    def pseudonymize(
        self,
        text: str,
        custom_terms: Optional[List[str]] = None,
        *,
        typed_terms: Optional[List[Tuple[str, str]]] = None,
        internal_domains: Optional[List[str]] = None,
        seed: Optional[VaultResult] = None,
    ) -> VaultResult:
        """
        Replace sensitive values in `text` with stable typed tokens.

        `seed` continues an existing VaultResult: the same values keep their
        tokens and counters never restart, so a second sealing pass (wire DLP)
        cannot mint a colliding token like a duplicate [TERM_1].
        """
        original = text or ""
        vault: Dict[str, str] = dict(seed.vault) if seed else {}
        by_original: Dict[str, str] = dict(seed.by_original) if seed else {}
        counters: Dict[str, int] = dict(seed.counters) if seed else {}
        counts: Dict[str, int] = dict(seed.counts) if seed else {}

        def _token_for(value: str, etype: str) -> str:
            # Stable: same value -> same token, so relationships are preserved.
            if value in by_original:
                return by_original[value]
            counters[etype] = counters.get(etype, 0) + 1
            token = f"[{etype}_{counters[etype]}]"
            by_original[value] = token
            vault[token] = value
            counts[etype] = counts.get(etype, 0) + 1
            return token

        safe = original

        # Caller-supplied sensitive terms (names, codenames) first, verbatim.
        for term in (custom_terms or []):
            term = (term or "").strip()
            if not term or term.startswith("["):
                continue
            pattern = re.compile(re.escape(term), re.IGNORECASE)
            safe = pattern.sub(lambda m, t=term: _token_for(t, "TERM"), safe)

        # Typed residuals from a DLP pass keep their semantic type.
        for etype, value in (typed_terms or []):
            value = (value or "").strip()
            etype = (etype or "TERM").strip().upper() or "TERM"
            if not value or value.startswith("["):
                continue
            pattern = re.compile(re.escape(value))
            safe = pattern.sub(lambda m, v=value, t=etype: _token_for(v, t), safe)

        specs = list(_ENTITY_PATTERNS) + [
            _PatternSpec("INTERNAL_HOST", _internal_host_pattern(internal_domains))
        ]
        for spec in specs:
            def _repl(m, sp=spec):
                value = m.group(sp.value_group)
                if value is None:
                    return m.group(0)
                if _too_short_for_type(sp.etype, value):
                    return m.group(0)
                prefix = "".join(m.group(g) or "" for g in sp.keep_groups)
                return prefix + _token_for(value, sp.etype)

            safe = spec.pattern.sub(_repl, safe)

        total = sum(counts.values())
        return VaultResult(
            safe_text=safe,
            vault=vault,
            counts=counts,
            total=total,
            by_original=by_original,
            counters=counters,
        )

    def scan(
        self,
        text: str,
        custom_terms: Optional[List[str]] = None,
        *,
        internal_domains: Optional[List[str]] = None,
    ) -> List[Tuple[str, str]]:
        """
        Detect-only: return (type, value) for every sensitive entity found.
        Used by the wire-level DLP backstop to verify the EXACT outbound bytes.
        Never mutates anything and never logs values.
        """
        haystack = text or ""
        found: List[Tuple[str, str]] = []
        seen: set = set()

        for term in (custom_terms or []):
            term = (term or "").strip()
            if not term or term.startswith("["):
                continue
            if re.search(re.escape(term), haystack, re.IGNORECASE):
                key = ("TERM", term.lower())
                if key not in seen:
                    seen.add(key)
                    found.append(("TERM", term))

        specs = list(_ENTITY_PATTERNS) + [
            _PatternSpec("INTERNAL_HOST", _internal_host_pattern(internal_domains))
        ]
        for spec in specs:
            for m in spec.pattern.finditer(haystack):
                value = m.group(spec.value_group)
                if not value or _too_short_for_type(spec.etype, value):
                    continue
                key = (spec.etype, value)
                if key in seen:
                    continue
                seen.add(key)
                found.append((spec.etype, value))
        return found

    def rehydrate(self, text: str, vault: Dict[str, str]) -> str:
        """Put the real values back into the model's answer, locally."""
        out = text or ""
        # Longest tokens first so [EMAIL_10] isn't partially hit by [EMAIL_1].
        for token in sorted(vault.keys(), key=len, reverse=True):
            if token in out:
                out = out.replace(token, vault[token])
            else:
                # Tolerate light reformatting by the model (case / spacing).
                loose = re.compile(re.escape(token), re.IGNORECASE)
                out = loose.sub(lambda m, v=vault[token]: v, out)
        return out


pseudonymization_vault = PseudonymizationVault()

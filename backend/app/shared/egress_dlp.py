"""
Wire-level egress DLP — the last line of defense before anything leaves the TEE.

The Pseudonymization Vault removes sensitive values from the PROMPT. This module
verifies the actual OUTBOUND WIRE (the exact URL + serialized request body that
would hit the network) so that a builder bug, an escaping quirk, or a pattern
the first pass missed can never leak silently.

Flow (used by the Confidential Sandbox "Sealed Relay"):

  1. Seal: pseudonymize the prompt inside the boundary (pass 1).
  2. Build: construct the EXACT wire (URL + body) that would be sent.
  3. Scan: re-detect sensitive entities on the wire itself — including every
     original value in the vault (a "vault miss" means the safe text was not
     used correctly somewhere).
  4. Clean: if residuals are found, vault THEM too (seeded, so tokens never
     collide) and rebuild. Re-scan.
  5. Verdict:
       - "clean"    -> nothing sensitive was ever on the wire (pass 1 sufficed)
       - "cleaned"  -> residuals were caught and sealed before anything left
       - "blocked"  -> the wire could not be made clean; NOTHING is sent and
                       the caller answers locally instead (fail-safe: the user
                       still gets an answer, the data still never leaves)

The provider's own API credential (Authorization header / API key) is exempt:
sending YOUR key to THE provider is the authentication mechanism, not a leak.

Nothing in this module logs, stores, or returns raw sensitive values — verdicts
carry only types and counts.
"""

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

from app.pseudonymizer import VaultResult, pseudonymization_vault

# Structural values that legitimately appear in a wire we build ourselves and
# must not be treated as leaks (loopback endpoints in dev overrides, etc.).
_STRUCTURAL_EXEMPT = {"127.0.0.1", "0.0.0.0", "::1", "localhost"}

_MIN_RESIDUAL_LEN = 4  # ignore degenerate 1-3 char "values" when scanning


@dataclass
class WireBuild:
    """The exact outbound request a provider call would make."""
    url: str
    body_text: str
    # Extra strings that are part of the wire but built from config (never from
    # user text) — scanned for vault misses only.
    aux_text: str = ""


@dataclass
class SealVerdict:
    ok: bool                       # True => wire is verified clean, safe to send
    verdict: str                   # clean | cleaned | blocked
    safe_text: str                 # final pseudonymized text (send THIS)
    vault: Dict[str, str] = field(default_factory=dict)   # token -> original (never leaves)
    report: Dict[str, Any] = field(default_factory=dict)  # counts/types only
    passes: int = 1
    residuals_after_pass1: int = 0
    residuals_final: int = 0
    residual_types: Dict[str, int] = field(default_factory=dict)
    wire_chars_scanned: int = 0

    def public_summary(self) -> Dict[str, Any]:
        """Content-free summary safe for receipts, proofs, and audit records."""
        return {
            "wire_dlp": True,
            "verdict": self.verdict,
            "passes": self.passes,
            "residuals_after_pass1": self.residuals_after_pass1,
            "residuals_final": self.residuals_final,
            "residual_types": dict(self.residual_types),
            "wire_chars_scanned": self.wire_chars_scanned,
            "sensitive_values_on_wire": self.residuals_final,
        }


def _is_exempt(value: str, exempt_values: set) -> bool:
    v = (value or "").strip()
    if not v or len(v) < _MIN_RESIDUAL_LEN:
        return True
    if v in _STRUCTURAL_EXEMPT:
        return True
    for ex in exempt_values:
        if not ex:
            continue
        # The credential itself, or any substring relationship (a key fragment
        # inside a URL-encoded form still counts as the credential).
        if v == ex or v in ex or ex in v:
            return True
    return False


def scan_wire(
    build: WireBuild,
    *,
    vault: Dict[str, str],
    custom_terms: Optional[List[str]] = None,
    exempt_values: Optional[List[str]] = None,
    internal_domains: Optional[List[str]] = None,
) -> List[Tuple[str, str]]:
    """
    Return (type, value) residuals found on the wire. Empty list == clean.

    Two independent detectors:
      a) VAULT MISS — any ORIGINAL value from the vault present anywhere in the
         wire (url, body, aux). Strongest signal: it means pseudonymized text
         was not what got serialized.
      b) PATTERN HIT — entity patterns / custom terms matching the BODY (the
         only wire part that carries user-derived text).
    """
    exempt = {e for e in (exempt_values or []) if e}
    residuals: List[Tuple[str, str]] = []
    seen: set = set()

    full_wire = "\n".join(part for part in (build.url, build.body_text, build.aux_text) if part)

    # (a) vault-miss scan across the whole wire.
    for token, original in (vault or {}).items():
        if _is_exempt(original, exempt):
            continue
        if original in full_wire:
            etype = token.strip("[]").rsplit("_", 1)[0] or "VALUE"
            key = (f"VAULT_MISS_{etype}", original)
            if key not in seen:
                seen.add(key)
                residuals.append((etype, original))

    # (b) fresh entity/custom-term scan on the body text.
    for etype, value in pseudonymization_vault.scan(
        build.body_text, custom_terms=custom_terms, internal_domains=internal_domains
    ):
        if _is_exempt(value, exempt):
            continue
        key = (etype, value)
        if key not in seen:
            seen.add(key)
            residuals.append((etype, value))

    return residuals


def seal_and_verify(
    *,
    text: str,
    build_wire: Callable[[str], WireBuild],
    custom_terms: Optional[List[str]] = None,
    exempt_values: Optional[List[str]] = None,
    internal_domains: Optional[List[str]] = None,
    max_passes: int = 2,
) -> SealVerdict:
    """
    Seal `text`, then verify the EXACT wire `build_wire(safe_text)` would send.
    Residuals get vaulted and the wire is rebuilt; if it still cannot be made
    clean within `max_passes`, the verdict is "blocked" and ok=False — the
    caller must NOT send and should answer locally instead.
    """
    max_passes = max(1, int(max_passes))
    sealed = pseudonymization_vault.pseudonymize(
        text, custom_terms=custom_terms, internal_domains=internal_domains
    )

    residuals: List[Tuple[str, str]] = []
    residuals_after_pass1 = 0
    wire_chars = 0
    passes_run = 0

    for pass_n in range(1, max_passes + 1):
        passes_run = pass_n
        build = build_wire(sealed.safe_text)
        wire_chars = len(build.url) + len(build.body_text) + len(build.aux_text)
        residuals = scan_wire(
            build,
            vault=sealed.vault,
            custom_terms=custom_terms,
            exempt_values=exempt_values,
            internal_domains=internal_domains,
        )
        if pass_n == 1:
            residuals_after_pass1 = len(residuals)
        if not residuals:
            verdict = "clean" if pass_n == 1 else "cleaned"
            return SealVerdict(
                ok=True,
                verdict=verdict,
                safe_text=sealed.safe_text,
                vault=sealed.vault,
                report=sealed.report(),
                passes=pass_n,
                residuals_after_pass1=residuals_after_pass1,
                residuals_final=0,
                residual_types={},
                wire_chars_scanned=wire_chars,
            )
        if pass_n < max_passes:
            # Vault the residuals themselves (seeded: tokens never collide) and
            # try again with the deeper-sealed text.
            sealed = pseudonymization_vault.pseudonymize(
                sealed.safe_text,
                typed_terms=residuals,
                internal_domains=internal_domains,
                seed=sealed,
            )

    # Could not be made clean -> refuse to send anything. Counts only, no values.
    residual_types: Dict[str, int] = {}
    for etype, _value in residuals:
        residual_types[etype] = residual_types.get(etype, 0) + 1
    return SealVerdict(
        ok=False,
        verdict="blocked",
        safe_text=sealed.safe_text,
        vault=sealed.vault,
        report=sealed.report(),
        passes=passes_run,
        residuals_after_pass1=residuals_after_pass1,
        residuals_final=len(residuals),
        residual_types=residual_types,
        wire_chars_scanned=wire_chars,
    )

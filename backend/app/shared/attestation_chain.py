"""
Full-System Attestation Chain.

Implements the layered TEE trust model described in the reference material
(Nillion PrivateLLM / TEE attestation), on top of AEGIS's existing signature +
nonce + staleness verification:

  Layer 1 — Hardware attestation      (already: signed report, cert chain, nonce)
  Layer 2 — Measured boot chain       firmware -> bootloader -> kernel(+cmdline)
                                      -> initramfs, each hash compared to a
                                      known-good reference; composite recomputed
  Layer 3 — Software attestation      live application-binary hash vs expected
  Layer 4 — GPU TEE attestation       second enclave (e.g. NVIDIA CC) where the
                                      prompt is decrypted only inside the GPU
  Cross-cutting — Reference freshness  the docs' main drawback: stale known-good
                                      references silently weaken every check.

The reference registry (known-good hashes + `updated_at`) is the trust anchor.
Any single-bit change in any component changes its hash and fails the layer.

Everything degrades gracefully: when a layer is not configured it is reported as
`configured: false` (not a hard failure) so default dev runs still work; the
`overall_valid` flag is true only across the layers that are actually enforced.
"""

import hashlib
import json
import os
import time
from typing import Any, Dict, List, Optional

from app.shared.attestation import verify_attestation_document
from app.shared.attestation_bundle import (
    resolve_cpu_attestation_source,
    resolve_gpu_attestation_sources,
    resolve_reference_source,
)
from app.shared.config import settings


def _load_json_or_path(raw: str) -> Dict[str, Any]:
    raw = (raw or "").strip()
    if not raw:
        return {}
    try:
        if os.path.exists(raw):
            with open(raw, "r", encoding="utf-8") as f:
                doc = json.load(f)
        else:
            doc = json.loads(raw)
        return dict(doc) if isinstance(doc, dict) else {}
    except Exception:
        return {}


def _to_epoch(value: Any) -> Optional[int]:
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return int(value)
    import datetime
    raw = str(value).strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.datetime.fromisoformat(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return int(dt.timestamp())
    except Exception:
        return None


def _norm(h: Any) -> str:
    return str(h or "").strip().lower()


def _csv_unique(values: List[str]) -> List[str]:
    out: List[str] = []
    seen = set()
    for value in values:
        norm = str(value or "").strip()
        if not norm or norm in seen:
            continue
        seen.add(norm)
        out.append(norm)
    return out


def load_reference() -> Dict[str, Any]:
    source = resolve_reference_source(settings.TEE_REFERENCE_MEASUREMENTS)
    return _load_json_or_path(source)


def _reference_freshness(reference: Dict[str, Any]) -> Dict[str, Any]:
    if not reference:
        return {"configured": False, "fresh": False, "age_seconds": None, "reason": "REFERENCE_NOT_CONFIGURED"}
    updated = _to_epoch(reference.get("updated_at"))
    if updated is None:
        return {"configured": True, "fresh": False, "age_seconds": None, "reason": "REFERENCE_UPDATED_AT_MISSING"}
    age = int(time.time()) - updated
    max_age = max(60, int(settings.TEE_REFERENCE_MAX_AGE_SECONDS))
    fresh = age <= max_age
    return {
        "configured": True,
        "fresh": fresh,
        "age_seconds": age,
        "max_age_seconds": max_age,
        "reason": "" if fresh else "REFERENCE_STALE",
    }


def _verify_boot_chain(claims: Dict[str, Any], reference: Dict[str, Any]) -> Dict[str, Any]:
    """Verify each measured boot-chain component against known-good hashes."""
    ref_chain = {k: [_norm(x) for x in v] for k, v in (reference.get("boot_chain", {}) or {}).items()}
    attested = {k: _norm(v) for k, v in (claims.get("boot_chain", {}) or {}).items()}
    order = [c.strip() for c in settings.TEE_BOOT_CHAIN_COMPONENTS if c.strip()]

    if not ref_chain:
        return {"configured": False, "ok": False, "components": [], "composite": "",
                "reason": "BOOT_CHAIN_REFERENCE_NOT_CONFIGURED"}

    components: List[Dict[str, Any]] = []
    all_ok = True
    ordered_hashes: List[str] = []
    for name in order:
        actual = attested.get(name, "")
        known_good = ref_chain.get(name, [])
        ok = bool(actual) and actual in known_good
        if not ok:
            all_ok = False
        ordered_hashes.append(actual)
        components.append({
            "name": name,
            "present": bool(actual),
            "matches_known_good": ok,
            "actual_prefix": actual[:16],
        })

    # Recompute the composite measurement from the ordered component hashes and
    # compare with the attested composite if the report carries one.
    composite = hashlib.sha256(":".join(ordered_hashes).encode("utf-8")).hexdigest()
    composite_variants = {composite, f"sha256:{composite}"}
    attested_composite = _norm(claims.get("composite") or claims.get("composite_measurement"))
    composite_required = bool(settings.TEE_REQUIRE_BOOT_CHAIN_COMPOSITE)
    composite_reason = ""
    if composite_required and not attested_composite:
        composite_ok = False
        composite_reason = "ATTESTED_BOOT_COMPOSITE_MISSING"
    else:
        composite_ok = (not attested_composite) or (attested_composite in composite_variants)
        if attested_composite and not composite_ok:
            composite_reason = "ATTESTED_BOOT_COMPOSITE_MISMATCH"
    if not composite_ok:
        all_ok = False

    return {
        "configured": True,
        "ok": all_ok,
        "components": components,
        "composite": composite,
        "composite_required": composite_required,
        "attested_composite_present": bool(attested_composite),
        "composite_matches": composite_ok,
        "composite_reason": composite_reason,
    }


def _verify_software(claims: Dict[str, Any], reference: Dict[str, Any]) -> Dict[str, Any]:
    """Software attestation: live application-binary hash vs expected set."""
    expected = [_norm(x) for x in (reference.get("app_binary", []) or [])]
    actual = _norm(claims.get("app_binary") or claims.get("application_hash"))
    if not expected:
        return {
            "configured": False,
            "ok": False,
            "enforced": bool(settings.TEE_SOFTWARE_ATTESTATION_REQUIRED),
            "reason": "APP_BINARY_REFERENCE_NOT_CONFIGURED",
            "reasons": ["APP_BINARY_REFERENCE_NOT_CONFIGURED"],
        }

    reasons: List[str] = []
    ok = bool(actual) and actual in expected
    if not ok:
        reasons.append("APP_BINARY_HASH_MISMATCH")

    gate = claims.get("software_attestation", {})
    gate_required = bool(settings.TEE_SOFTWARE_ATTESTATION_GATE_REQUIRED)
    if gate_required:
        if not isinstance(gate, dict):
            reasons.append("SOFTWARE_GATE_MISSING")
        else:
            live_verified = bool(gate.get("live_verified"))
            if not live_verified:
                reasons.append("SOFTWARE_GATE_NOT_VERIFIED")
            live_hash = _norm(gate.get("live_hash") or gate.get("app_binary"))
            if live_hash and actual and live_hash != actual:
                reasons.append("SOFTWARE_GATE_HASH_MISMATCH")
            verifier = _norm(gate.get("verifier"))
            allowed_verifiers = {_norm(v) for v in (settings.TEE_SOFTWARE_ATTESTATION_ALLOWED_VERIFIERS or []) if _norm(v)}
            if not verifier:
                reasons.append("SOFTWARE_GATE_VERIFIER_MISSING")
            if allowed_verifiers and verifier and verifier not in allowed_verifiers:
                reasons.append("SOFTWARE_GATE_VERIFIER_NOT_ALLOWLISTED")
            checked_epoch = _to_epoch(gate.get("checked_at") or gate.get("issued_at"))
            if checked_epoch is None:
                reasons.append("SOFTWARE_GATE_TIMESTAMP_INVALID")
            else:
                age = int(time.time()) - checked_epoch
                if age > max(30, int(settings.TEE_SOFTWARE_ATTESTATION_MAX_AGE_SECONDS)):
                    reasons.append("SOFTWARE_GATE_STALE")

    enforced = bool(settings.TEE_SOFTWARE_ATTESTATION_REQUIRED)
    effective_ok = ok and not reasons if enforced else (ok and ("APP_BINARY_HASH_MISMATCH" not in reasons))
    return {
        "configured": True,
        "ok": effective_ok,
        "enforced": enforced,
        "gate_required": gate_required,
        "app_hash_present": bool(actual),
        "actual_prefix": actual[:16],
        "reasons": reasons,
    }


def _gpu_attestation_sources() -> List[str]:
    docs = resolve_gpu_attestation_sources(
        configured_primary=settings.TEE_GPU_ATTESTATION_DOC,
        configured_docs=list(settings.TEE_GPU_ATTESTATION_DOCS or []),
    )
    return _csv_unique(docs)


def _gpu_reference_allowlists(reference: Dict[str, Any], provider: str) -> Dict[str, set[str]]:
    measurements = {_norm(x) for x in (reference.get("gpu_measurement", []) or []) if _norm(x)}
    signers = {_norm(x) for x in (reference.get("gpu_signers", []) or []) if _norm(x)}
    devices = reference.get("gpu_devices", [])
    if isinstance(devices, list):
        for dev in devices:
            if not isinstance(dev, dict):
                continue
            dev_provider = _norm(dev.get("provider"))
            if dev_provider and dev_provider != _norm(provider):
                continue
            measurements |= {
                _norm(x)
                for x in (dev.get("measurements", dev.get("gpu_measurement", [])) or [])
                if _norm(x)
            }
            signers |= {
                _norm(x)
                for x in (dev.get("signers", dev.get("gpu_signers", [])) or [])
                if _norm(x)
            }
    return {"measurements": measurements, "signers": signers}


def _verify_gpu_device(raw_doc: Dict[str, Any], source: str, reference: Dict[str, Any]) -> Dict[str, Any]:
    result = verify_attestation_document(raw_doc)
    reasons = list(result.errors)

    # GPU measurement allowlist: config + reference registry (+ optional per-provider device block).
    allow = {m.strip().lower() for m in settings.TEE_GPU_EXPECTED_MEASUREMENTS if m.strip()}
    ref_allow = _gpu_reference_allowlists(reference, result.provider)
    allow |= ref_allow["measurements"]
    if allow and _norm(result.measurement) not in allow:
        reasons.append("GPU_MEASUREMENT_NOT_ALLOWLISTED")

    allow_signers = {s.strip().lower() for s in settings.TEE_GPU_EXPECTED_SIGNERS if s.strip()}
    allow_signers |= ref_allow["signers"]
    if allow_signers and _norm(result.signer) not in allow_signers:
        reasons.append("GPU_SIGNER_NOT_ALLOWLISTED")

    ok = result.valid and not reasons
    return {
        "source": source,
        "configured": True,
        "ok": ok,
        "provider": result.provider,
        "measurement_prefix": (result.measurement or "")[:16],
        "signer": result.signer,
        "reasons": reasons,
    }


def _verify_gpu(reference: Dict[str, Any]) -> Dict[str, Any]:
    """GPU TEE attestation (second enclave). Supports one or many GPUs."""
    sources = _gpu_attestation_sources()
    if not sources:
        return {
            "configured": False,
            "ok": False,
            "required": bool(settings.TEE_REQUIRE_GPU_ATTESTATION),
            "mode": settings.TEE_GPU_VERIFICATION_MODE,
            "reason": "GPU_ATTESTATION_NOT_CONFIGURED",
            "devices": [],
        }

    devices: List[Dict[str, Any]] = []
    for source in sources:
        raw = _load_json_or_path(source)
        if not raw:
            devices.append(
                {
                    "source": source,
                    "configured": False,
                    "ok": False,
                    "provider": "",
                    "measurement_prefix": "",
                    "signer": "",
                    "reasons": ["GPU_ATTESTATION_DOC_UNREADABLE"],
                }
            )
            continue
        devices.append(_verify_gpu_device(raw, source, reference))

    mode = settings.TEE_GPU_VERIFICATION_MODE
    valid_devices = sum(1 for d in devices if d.get("ok"))
    if mode == "all":
        overall_ok = bool(devices) and all(bool(d.get("ok")) for d in devices)
    else:
        overall_ok = any(bool(d.get("ok")) for d in devices)

    first = devices[0] if devices else {}
    aggregate_reasons: List[str] = []
    if not overall_ok:
        for d in devices:
            for reason in d.get("reasons", []):
                aggregate_reasons.append(f"{d.get('source', 'gpu')}:{reason}")

    return {
        "configured": True,
        "ok": overall_ok,
        "required": bool(settings.TEE_REQUIRE_GPU_ATTESTATION),
        "mode": mode,
        "provider": first.get("provider", ""),
        "measurement_prefix": first.get("measurement_prefix", ""),
        "signer": first.get("signer", ""),
        "reasons": aggregate_reasons,
        "devices": devices,
        "total_devices": len(devices),
        "valid_devices": valid_devices,
    }


def verify_attestation_chain(cpu_doc: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """
    Verify the full trust chain. `cpu_doc` defaults to the configured CPU
    attestation document; its `claims` carry the boot_chain and app_binary.
    """
    reference = load_reference()
    if cpu_doc is None:
        source = resolve_cpu_attestation_source(settings.TEE_ATTESTATION_DOC)
        cpu_doc = _load_json_or_path(source)
    claims = dict(cpu_doc.get("claims", {})) if isinstance(cpu_doc.get("claims", {}), dict) else {}

    # Layer 1: hardware attestation (reuse the full verifier).
    hw = verify_attestation_document(cpu_doc) if cpu_doc else None
    hardware = {
        "configured": bool(cpu_doc),
        "ok": bool(hw and hw.valid),
        "provider": hw.provider if hw else settings.TEE_PROVIDER,
        "measurement_prefix": (hw.measurement[:16] if hw else ""),
        "nonce_seen": bool(hw and hw.nonce),
        "reasons": list(hw.errors) if hw else ["HARDWARE_ATTESTATION_NOT_CONFIGURED"],
    }

    freshness = _reference_freshness(reference)
    boot = _verify_boot_chain(claims, reference)
    software = _verify_software(claims, reference)
    gpu = _verify_gpu(reference)

    # overall_valid: every ENFORCED layer must pass. A layer is enforced when it
    # is configured, plus GPU when explicitly required, plus freshness when the
    # policy fails closed on stale references.
    enforced_fail = False
    if hardware["configured"] and not hardware["ok"]:
        enforced_fail = True
    if boot["configured"] and not boot["ok"]:
        enforced_fail = True
    if (software["configured"] and not software["ok"]) or (
        settings.TEE_SOFTWARE_ATTESTATION_REQUIRED and not software.get("ok", False)
    ):
        enforced_fail = True
    if gpu["required"] and not gpu["ok"]:
        enforced_fail = True
    if settings.TEE_REQUIRE_REFERENCE_MEASUREMENTS and not bool(reference):
        enforced_fail = True
    if settings.TEE_FAIL_ON_STALE_REFERENCE and freshness["configured"] and not freshness["fresh"]:
        enforced_fail = True

    layers = [
        {"layer": "hardware_attestation", **hardware},
        {"layer": "boot_chain_measurement", **boot},
        {"layer": "software_attestation", **software},
        {"layer": "gpu_tee_attestation", **gpu},
        {"layer": "reference_freshness", **freshness},
    ]
    return {
        "overall_valid": not enforced_fail,
        "reference_required": bool(settings.TEE_REQUIRE_REFERENCE_MEASUREMENTS),
        "reference_configured": bool(reference),
        "reference_fresh": freshness.get("fresh", False),
        "boot_chain_components": settings.TEE_BOOT_CHAIN_COMPONENTS,
        "layers": layers,
    }


def gpu_gate_ok() -> bool:
    """True if the GPU TEE requirement is satisfied (for confidential inference)."""
    if not settings.TEE_REQUIRE_GPU_ATTESTATION:
        return True
    return bool(_verify_gpu(load_reference()).get("ok"))

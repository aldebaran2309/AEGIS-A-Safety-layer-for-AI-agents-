import os
from typing import Dict, List


def _backend_root() -> str:
    # .../backend/app/shared -> .../backend
    return os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))


def local_bundle_paths() -> Dict[str, str]:
    bundle_dir = os.path.join(_backend_root(), "attest_out")
    return {
        "bundle_dir": bundle_dir,
        "cpu": os.path.join(bundle_dir, "cpu_attestation.json"),
        "gpu_primary": os.path.join(bundle_dir, "gpu_attestation.json"),
        "gpu_integrated": os.path.join(bundle_dir, "gpu_attestation_integrated.json"),
        "reference": os.path.join(bundle_dir, "reference_measurements.json"),
    }


def _existing_file(path: str) -> bool:
    return bool(path and os.path.isfile(path))


def resolve_cpu_attestation_source(configured: str) -> str:
    raw = (configured or "").strip()
    if raw:
        return raw
    candidate = local_bundle_paths()["cpu"]
    return candidate if _existing_file(candidate) else ""


def resolve_reference_source(configured: str) -> str:
    raw = (configured or "").strip()
    if raw:
        return raw
    candidate = local_bundle_paths()["reference"]
    return candidate if _existing_file(candidate) else ""


def resolve_gpu_attestation_sources(
    *,
    configured_primary: str,
    configured_docs: List[str],
) -> List[str]:
    out: List[str] = []
    seen = set()

    def add(value: str) -> None:
        norm = (value or "").strip()
        if not norm or norm in seen:
            return
        seen.add(norm)
        out.append(norm)

    for source in configured_docs or []:
        add(source)
    add(configured_primary)
    if out:
        return out

    defaults = local_bundle_paths()
    add(defaults["gpu_primary"])
    add(defaults["gpu_integrated"])
    return [source for source in out if _existing_file(source)]

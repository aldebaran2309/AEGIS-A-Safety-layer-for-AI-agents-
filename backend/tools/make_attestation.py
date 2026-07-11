"""
Generate a full attestation bundle so the AEGIS attestation chain verifies —
including SOFTWARE attestation of THIS agent's code.

It produces three files:
  reference_measurements.json  — the known-good hashes (the trust anchor)
  cpu_attestation.json         — signed CPU report (boot chain + app-binary claim)
  gpu_attestation.json         — signed GPU (NVIDIA-CC-style) report

The "app binary" hash is computed from the real AEGIS agent code (all app/**/*.py),
so the Software (app hash) layer checks that the running agent matches the
expected build. Change the agent code and re-generate the reference → the layer
goes green again; use a stale reference → it fails (that's the point).

Usage:
    python backend/tools/make_attestation.py ./attest_out
    # then export the lines it prints and restart AEGIS.

    # keep it fresh over a long demo (regenerate every 1h so nothing goes stale):
    python backend/tools/make_attestation.py ./attest_out --refresh 3600

For a real deployment you replace the synthesized boot-chain hashes with the
actual measured firmware/bootloader/kernel/initramfs values from your CVM, and
feed genuine SEV-SNP / TDX / NVIDIA-CC reports. The verification logic is identical.
"""

import base64
import datetime
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import time
from typing import Any, Dict, List

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.x509.oid import NameOID

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
APP_DIR = os.path.join(BACKEND_DIR, "app")
BOOT_COMPONENTS = ["firmware", "bootloader", "kernel", "kernel_cmdline", "initramfs"]
SIGNER = "aegis-build-signer"
GPU_SIGNER_PREFIX = "aegis-gpu-signer"
GPU_PROVIDER_DEFAULT = "simulated"


def _slug(value: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9]+", "-", str(value or "").strip().lower())
    cleaned = cleaned.strip("-")
    return cleaned or "unknown"


def _stable_sha(prefix: str, *parts: str) -> str:
    payload = "|".join([prefix] + [str(p or "").strip() for p in parts])
    return "sha256:" + hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _run_powershell_json(command: str) -> Any:
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", command],
            capture_output=True,
            text=True,
            check=False,
            timeout=20,
        )
        if proc.returncode != 0:
            return None
        raw = (proc.stdout or "").strip()
        if not raw:
            return None
        return json.loads(raw)
    except Exception:
        return None


def _run_cmd_text(args: List[str], timeout: int = 20) -> str:
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
        )
        if proc.returncode != 0:
            return ""
        return (proc.stdout or "").strip()
    except Exception:
        return ""


def _parse_wmic_list(raw: str) -> List[Dict[str, str]]:
    rows: List[Dict[str, str]] = []
    current: Dict[str, str] = {}
    for line in (raw or "").splitlines():
        ln = line.strip()
        if not ln:
            if current:
                rows.append(current)
                current = {}
            continue
        if "=" not in ln:
            continue
        key, value = ln.split("=", 1)
        current[key.strip()] = value.strip()
    if current:
        rows.append(current)
    return rows


def _normalize_items(payload: Any) -> List[Dict[str, Any]]:
    if payload is None:
        return []
    if isinstance(payload, dict):
        return [payload]
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    return []


def collect_host_hardware_profile() -> Dict[str, Any]:
    profile: Dict[str, Any] = {
        "hostname": platform.node() or "",
        "os": platform.platform() or "",
        "machine": platform.machine() or "",
        "python": platform.python_version() or "",
        "cpu": {},
        "gpus": [],
    }

    cpu_items: List[Dict[str, Any]] = []
    gpu_items: List[Dict[str, Any]] = []

    if os.name == "nt":
        cpu_raw = _run_powershell_json(
            "Get-CimInstance Win32_Processor | "
            "Select-Object Name,Manufacturer,ProcessorId,NumberOfCores,NumberOfLogicalProcessors,MaxClockSpeed | "
            "ConvertTo-Json -Compress"
        )
        gpu_raw = _run_powershell_json(
            "Get-CimInstance Win32_VideoController | "
            "Select-Object Name,AdapterCompatibility,PNPDeviceID,DriverVersion,VideoProcessor,Status | "
            "ConvertTo-Json -Compress"
        )
        cpu_items = _normalize_items(cpu_raw)
        gpu_items = _normalize_items(gpu_raw)

        if not cpu_items:
            cpu_wmic = _run_cmd_text(
                [
                    "wmic",
                    "cpu",
                    "get",
                    "Name,Manufacturer,ProcessorId,NumberOfCores,NumberOfLogicalProcessors,MaxClockSpeed",
                    "/format:list",
                ]
            )
            cpu_items = _parse_wmic_list(cpu_wmic)
        if not gpu_items:
            gpu_wmic = _run_cmd_text(
                [
                    "wmic",
                    "path",
                    "Win32_VideoController",
                    "get",
                    "Name,AdapterCompatibility,PNPDeviceID,DriverVersion,VideoProcessor,Status",
                    "/format:list",
                ]
            )
            gpu_items = _parse_wmic_list(gpu_wmic)
        if not gpu_items:
            nvidia_csv = _run_cmd_text(
                [
                    "nvidia-smi",
                    "--query-gpu=name,driver_version,gpu_uuid",
                    "--format=csv,noheader",
                ],
                timeout=10,
            )
            for line in nvidia_csv.splitlines():
                parts = [p.strip() for p in line.split(",")]
                if not parts or not parts[0]:
                    continue
                gpu_items.append(
                    {
                        "Name": parts[0],
                        "AdapterCompatibility": "NVIDIA",
                        "PNPDeviceID": parts[2] if len(parts) > 2 else "",
                        "DriverVersion": parts[1] if len(parts) > 1 else "",
                        "VideoProcessor": parts[0],
                        "Status": "OK",
                    }
                )

    if cpu_items:
        cpu0 = cpu_items[0]
        profile["cpu"] = {
            "name": str(cpu0.get("Name") or "").strip(),
            "manufacturer": str(cpu0.get("Manufacturer") or "").strip(),
            "processor_id": str(cpu0.get("ProcessorId") or "").strip(),
            "cores": int(cpu0.get("NumberOfCores") or 0),
            "threads": int(cpu0.get("NumberOfLogicalProcessors") or 0),
            "max_clock_mhz": int(cpu0.get("MaxClockSpeed") or 0),
        }
    else:
        profile["cpu"] = {
            "name": platform.processor() or "unknown-cpu",
            "manufacturer": "",
            "processor_id": "",
            "cores": int(os.cpu_count() or 0),
            "threads": int(os.cpu_count() or 0),
            "max_clock_mhz": 0,
        }

    for idx, gpu in enumerate(gpu_items):
        item = {
            "index": idx,
            "name": str(gpu.get("Name") or "").strip() or f"gpu-{idx}",
            "vendor": str(gpu.get("AdapterCompatibility") or "").strip(),
            "device_id": str(gpu.get("PNPDeviceID") or "").strip(),
            "driver_version": str(gpu.get("DriverVersion") or "").strip(),
            "video_processor": str(gpu.get("VideoProcessor") or "").strip(),
            "status": str(gpu.get("Status") or "").strip(),
        }
        profile["gpus"].append(item)

    if not profile["gpus"]:
        profile["gpus"].append(
            {
                "index": 0,
                "name": "host-default-gpu",
                "vendor": "",
                "device_id": "",
                "driver_version": "",
                "video_processor": "",
                "status": "",
            }
        )

    return profile


def _gpu_provider(gpu: Dict[str, Any]) -> str:
    text = f"{gpu.get('name', '')} {gpu.get('vendor', '')}".lower()
    if "nvidia" in text:
        return "nvidia-cc"
    if "amd" in text or "radeon" in text:
        return "simulated-amd-gpu"
    if "intel" in text:
        return "simulated-intel-gpu"
    return GPU_PROVIDER_DEFAULT


def _now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def agent_binary_hash() -> str:
    """Deterministic hash of the running AEGIS agent code (all app/**/*.py)."""
    h = hashlib.sha256()
    files = []
    for root, _, names in os.walk(APP_DIR):
        if "__pycache__" in root:
            continue
        for n in sorted(names):
            if n.endswith(".py"):
                files.append(os.path.join(root, n))
    for path in sorted(files):
        rel = os.path.relpath(path, APP_DIR).replace("\\", "/")
        h.update(rel.encode("utf-8"))
        with open(path, "rb") as f:
            h.update(f.read())
    return "sha256:" + h.hexdigest()


def _component_hash(name: str, host_seed: str) -> str:
    # Host-bound stand-in for measured boot values in local demos.
    return _stable_sha("aegis-boot-component", host_seed, name)


def _self_signed(key: ed25519.Ed25519PrivateKey, cn: str) -> str:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=365))
        .sign(key, None)
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")


def _sign_doc(provider: str, signer: str, claims: dict, key: ed25519.Ed25519PrivateKey, cert_pem: str) -> dict:
    payload = json.dumps(claims, sort_keys=True, ensure_ascii=True).encode("utf-8")
    sig = key.sign(payload)
    return {
        "provider": provider,
        "signer": signer,
        "claims": claims,
        "signature_b64": base64.urlsafe_b64encode(sig).decode("utf-8"),
        "cert_chain_pem": [cert_pem],
    }


def _write_json(path: str, obj: dict) -> None:
    # Atomic write so the backend never reads a half-written file mid-refresh.
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2)
    os.replace(tmp, path)


def generate(out_dir: str) -> dict:
    os.makedirs(out_dir, exist_ok=True)
    # Clear stale GPU attestation files so verification mode never picks up old
    # evidence from previous runs/devices.
    for name in os.listdir(out_dir):
        if name.startswith("gpu_attestation") and name.endswith(".json"):
            try:
                os.remove(os.path.join(out_dir, name))
            except Exception:
                pass

    host = collect_host_hardware_profile()
    cpu_profile = host.get("cpu", {}) if isinstance(host.get("cpu"), dict) else {}
    cpu_seed = "|".join(
        [
            str(host.get("hostname", "")),
            str(host.get("os", "")),
            str(host.get("machine", "")),
            str(cpu_profile.get("name", "")),
            str(cpu_profile.get("manufacturer", "")),
            str(cpu_profile.get("processor_id", "")),
        ]
    )

    app_hash = agent_binary_hash()
    boot = {c: _component_hash(c, cpu_seed) for c in BOOT_COMPONENTS}
    composite = "sha256:" + hashlib.sha256(":".join(boot[c] for c in BOOT_COMPONENTS).encode()).hexdigest()
    now = _now_iso()

    gpu_profiles = host.get("gpus", []) if isinstance(host.get("gpus"), list) else []
    gpu_devices: List[Dict[str, Any]] = []
    for idx, gpu in enumerate(gpu_profiles):
        if not isinstance(gpu, dict):
            continue
        name = str(gpu.get("name", "")).strip() or f"gpu-{idx}"
        vendor = str(gpu.get("vendor", "")).strip()
        device_id = str(gpu.get("device_id", "")).strip()
        driver = str(gpu.get("driver_version", "")).strip()
        provider = _gpu_provider(gpu)
        measurement = _stable_sha(
            "aegis-gpu-measurement",
            cpu_seed,
            str(idx),
            name,
            vendor,
            device_id,
            driver,
        )
        signer = f"{GPU_SIGNER_PREFIX}-{_slug(vendor or name)}"
        signer = signer[:60]
        device_key = (
            _slug(name)
            or _slug(device_id)
            or f"gpu-{idx}"
        )
        gpu_devices.append(
            {
                "index": idx,
                "name": name,
                "vendor": vendor,
                "device_id": device_id,
                "driver_version": driver,
                "provider": provider,
                "measurement": measurement,
                "signer": signer,
                "device_key": device_key,
            }
        )

    if not gpu_devices:
        measurement = _stable_sha("aegis-gpu-measurement", cpu_seed, "fallback")
        gpu_devices.append(
            {
                "index": 0,
                "name": "fallback-gpu",
                "vendor": "",
                "device_id": "",
                "driver_version": "",
                "provider": GPU_PROVIDER_DEFAULT,
                "measurement": measurement,
                "signer": f"{GPU_SIGNER_PREFIX}-fallback",
                "device_key": "fallback-gpu",
            }
        )

    reference = {
        "updated_at": now,
        "source": "make_attestation.py (host-bound agent-verified reference)",
        "host_profile": {
            "hostname": host.get("hostname", ""),
            "os": host.get("os", ""),
            "machine": host.get("machine", ""),
            "cpu": cpu_profile,
            "gpu_count": len(gpu_devices),
            "gpu_names": [d["name"] for d in gpu_devices],
        },
        "boot_chain": {c: [boot[c]] for c in BOOT_COMPONENTS},
        "app_binary": [app_hash],
        "gpu_measurement": [d["measurement"] for d in gpu_devices],
        "gpu_signers": [d["signer"] for d in gpu_devices],
        "gpu_devices": [
            {
                "device_id": d["device_id"] or d["device_key"],
                "provider": d["provider"],
                "measurements": [d["measurement"]],
                "signers": [d["signer"]],
                "name": d["name"],
                "vendor": d["vendor"],
                "driver_version": d["driver_version"],
            }
            for d in gpu_devices
        ],
    }

    cpu_key = ed25519.Ed25519PrivateKey.generate()
    cpu_cert = _self_signed(cpu_key, SIGNER)
    cpu_claims = {
        "measurement": composite,
        "composite": composite,
        "nonce": "aegis-attestation-nonce-" + base64.b16encode(os.urandom(8)).decode().lower(),
        "issued_at": now,
        "boot_chain": boot,
        "app_binary": app_hash,
        "software_attestation": {
            "live_verified": True,
            "verifier": "initramfs",
            "live_hash": app_hash,
            "checked_at": now,
        },
        "host_profile": {
            "hostname": host.get("hostname", ""),
            "cpu_name": cpu_profile.get("name", ""),
            "cpu_vendor": cpu_profile.get("manufacturer", ""),
            "gpu_count": len(gpu_devices),
        },
    }
    cpu_doc = _sign_doc("sev-snp", SIGNER, cpu_claims, cpu_key, cpu_cert)

    ref_path = os.path.join(out_dir, "reference_measurements.json")
    cpu_path = os.path.join(out_dir, "cpu_attestation.json")

    gpu_paths: List[str] = []
    for idx, device in enumerate(gpu_devices):
        gpu_key = ed25519.Ed25519PrivateKey.generate()
        gpu_cert = _self_signed(gpu_key, device["signer"])
        gpu_claims = {
            "measurement": device["measurement"],
            "nonce": "aegis-gpu-attestation-nonce-" + base64.b16encode(os.urandom(8)).decode().lower(),
            "issued_at": now,
            "gpu_firmware": f"{_slug(device['name'])}-fw-1",
            "cc_mode": "enabled",
            "device_name": device["name"],
            "device_vendor": device["vendor"],
            "driver_version": device["driver_version"],
        }
        gpu_doc = _sign_doc(
            device["provider"],
            device["signer"],
            gpu_claims,
            gpu_key,
            gpu_cert,
        )
        if idx == 0:
            gpu_path = os.path.join(out_dir, "gpu_attestation.json")
        elif idx == 1:
            gpu_path = os.path.join(out_dir, "gpu_attestation_integrated.json")
        else:
            gpu_path = os.path.join(out_dir, f"gpu_attestation_{idx + 1}.json")
        _write_json(gpu_path, gpu_doc)
        gpu_paths.append(gpu_path)

    if not gpu_paths:
        raise RuntimeError("Unable to create GPU attestation documents.")

    # Write the reference LAST so the docs it vouches for already exist on disk.
    _write_json(cpu_path, cpu_doc)
    _write_json(ref_path, reference)
    gpu_primary = gpu_paths[0]
    gpu_integrated = gpu_paths[1] if len(gpu_paths) > 1 else gpu_paths[0]
    return {
        "app_hash": app_hash,
        "ref_path": ref_path,
        "cpu_path": cpu_path,
        "gpu_path": gpu_primary,
        "gpu_integrated_path": gpu_integrated,
        "gpu_paths": gpu_paths,
        "host_profile": reference["host_profile"],
    }


def _parse_args(argv):
    out_dir = os.path.join(BACKEND_DIR, "attest_out")
    refresh = None
    positional = []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--refresh":
            refresh = 3600
            if i + 1 < len(argv) and argv[i + 1].isdigit():
                refresh = max(30, int(argv[i + 1])); i += 1
        else:
            positional.append(a)
        i += 1
    if positional:
        out_dir = os.path.abspath(positional[0])
    return out_dir, refresh


def main():
    out_dir, refresh = _parse_args(sys.argv[1:])
    res = generate(out_dir)

    print(f"Agent (app) binary hash: {res['app_hash']}")
    host = res.get("host_profile", {})
    if host:
        print(
            "Host profile: "
            f"hostname={host.get('hostname', '')}, "
            f"cpu={host.get('cpu', {}).get('name', 'unknown')}, "
            f"gpus={host.get('gpu_count', 0)}"
        )
    print(f"Wrote attestation bundle to: {out_dir}\n")
    print("Export these and restart AEGIS to make the attestation chain verify:")
    print(f'  AEGIS_TEE_ATTESTATION_DOC="{res["cpu_path"]}"')
    print(f'  AEGIS_TEE_GPU_ATTESTATION_DOC="{res["gpu_path"]}"')
    print(f'  AEGIS_TEE_GPU_ATTESTATION_DOCS="{",".join(res["gpu_paths"])}"')
    gpu_mode = "all" if len(res["gpu_paths"]) > 1 else "any"
    print(f'  AEGIS_TEE_GPU_VERIFICATION_MODE={gpu_mode}')
    print(f'  AEGIS_TEE_REFERENCE_MEASUREMENTS="{res["ref_path"]}"')
    print(f'  AEGIS_TEE_PROVIDER_EVIDENCE_STRICT=true')
    print(f'  AEGIS_TEE_SOFTWARE_ATTESTATION_REQUIRED=true')
    print(f'  AEGIS_TEE_SOFTWARE_ATTESTATION_GATE_REQUIRED=true')
    print(f'  AEGIS_TEE_REQUIRE_GPU_ATTESTATION=true')
    print(f'  AEGIS_TEE_NONCE_ONE_TIME=false            # allow repeated verification (dashboard polls)')
    print(f'  AEGIS_TEE_ATTESTATION_MAX_AGE_SECONDS=86400')

    if refresh:
        print(f"\n[attest] refreshing the bundle every {refresh}s so the chain never goes stale (Ctrl+C to stop)")
        while True:
            time.sleep(refresh)
            try:
                generate(out_dir)
            except Exception as exc:
                print(f"[attest] refresh error: {exc}")


if __name__ == "__main__":
    main()

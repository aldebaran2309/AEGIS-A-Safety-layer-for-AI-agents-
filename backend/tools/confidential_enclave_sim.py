"""
Reference confidential-inference enclave (SIMULATOR) with GPU attestation.

Stands in for a real hardware TEE (AMD SEV-SNP CPU + NVIDIA Confidential Compute
GPU) running an open LLM. It lets you exercise AEGIS's confidential-inference
handshake AND the CPU+GPU attestation gate end-to-end, locally.

It does three things:

  1. Serves POST /infer — receives ONLY ciphertext, decrypts inside the "enclave",
     runs a model (Ollama if reachable, else a stub), and returns a sealed reply.
     (Protocol matches app/tee_session.py::_call_confidential.)

  2. Emits a SIGNED GPU attestation document (`gpu_attestation.json`) — an
     ed25519 self-signed cert + a signature over the claims, exactly the shape
     app/shared/attestation.py verifies. Refreshed on a timer so `issued_at`
     stays fresh.

  3. Emits a matching known-good reference registry (`reference_measurements.json`)
     containing this enclave's GPU measurement + signer, so AEGIS's
     `AEGIS_TEE_REQUIRE_GPU_ATTESTATION` gate can pass.

Run:
    AEGIS_TEE_SEAL_KEY_B64=<key> python backend/tools/confidential_enclave_sim.py 8891 ./enclave_out

Then export what it prints and start AEGIS with confidential inference + GPU gate on.
"""

import base64
import datetime
import json
import os
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.x509.oid import NameOID


def _load_key() -> bytes:
    raw = os.getenv("AEGIS_TEE_SEAL_KEY_B64", "").strip()
    if not raw:
        raise SystemExit("Set AEGIS_TEE_SEAL_KEY_B64 (same value AEGIS uses) before running the enclave sim.")
    key = base64.urlsafe_b64decode(raw)
    if len(key) != 32:
        raise SystemExit("AEGIS_TEE_SEAL_KEY_B64 must decode to 32 bytes.")
    return key


KEY = _load_key()
OLLAMA_URL = os.getenv("AEGIS_LOCAL_TEE_MODEL_ENDPOINT", "http://127.0.0.1:11434/api/generate")
OLLAMA_MODEL = os.getenv("AEGIS_LOCAL_TEE_MODEL_NAME", "llama3.1")

# --- GPU attestation identity (fixed for this run) --------------------------
_SIGNING_KEY = ed25519.Ed25519PrivateKey.generate()
GPU_SIGNER = "aegis-enclave-gpu-signer"
# The GPU "launch measurement" of this enclave. In real hardware this is signed
# by NVIDIA in the CC attestation; here it is a stable per-run value.
GPU_MEASUREMENT = "sha256:" + base64.b16encode(os.urandom(16)).decode().lower()


def _self_signed_cert_pem() -> str:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, GPU_SIGNER)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(_SIGNING_KEY.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=365))
        .sign(_SIGNING_KEY, None)  # ed25519 signs with algorithm=None
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")


_CERT_PEM = _self_signed_cert_pem()


def build_signed_gpu_attestation() -> dict:
    """A fresh, signed GPU attestation document (shape AEGIS verifies)."""
    claims = {
        "measurement": GPU_MEASUREMENT,
        "nonce": "aegis-gpu-attestation-nonce-" + base64.b16encode(os.urandom(8)).decode().lower(),
        "issued_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "gpu_firmware": "nvidia-cc-enclave-sim-fw-1",
        "cc_mode": "enabled",
    }
    payload = json.dumps(claims, sort_keys=True, ensure_ascii=True).encode("utf-8")
    signature = _SIGNING_KEY.sign(payload)
    return {
        "provider": "nvidia-cc",
        "signer": GPU_SIGNER,
        "claims": claims,
        "signature_b64": base64.urlsafe_b64encode(signature).decode("utf-8"),
        "cert_chain_pem": [_CERT_PEM],
    }


def build_reference_registry() -> dict:
    return {
        "updated_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source": "confidential_enclave_sim (local demo)",
        "gpu_measurement": [GPU_MEASUREMENT],
        "gpu_signers": [GPU_SIGNER],
        "gpu_devices": [
            {
                "device_id": "nvidia-discrete",
                "provider": "nvidia-cc",
                "measurements": [GPU_MEASUREMENT],
                "signers": [GPU_SIGNER],
            }
        ],
    }


def _write_attestation_files(out_dir: str) -> None:
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "gpu_attestation.json"), "w", encoding="utf-8") as f:
        json.dump(build_signed_gpu_attestation(), f, indent=2)
    with open(os.path.join(out_dir, "reference_measurements.json"), "w", encoding="utf-8") as f:
        json.dump(build_reference_registry(), f, indent=2)


def _refresh_loop(out_dir: str) -> None:
    while True:
        try:
            _write_attestation_files(out_dir)  # keep issued_at / updated_at fresh
        except Exception as exc:
            print(f"[enclave] attestation refresh error: {exc}")
        time.sleep(60)


def _run_model(prompt: str) -> str:
    try:
        payload = {"model": OLLAMA_MODEL, "prompt": prompt, "stream": False}
        req = urllib.request.Request(
            OLLAMA_URL, data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"}, method="POST",
        )
        with urllib.request.urlopen(req, timeout=60) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        text = str(data.get("response", "")).strip()
        if text:
            return text
    except Exception:
        pass
    return f"[confidential-enclave stub answer] I processed your prompt ({len(prompt)} chars) inside the TEE."


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(n)
        try:
            wire = json.loads(raw)
        except Exception:
            self.send_response(400); self.end_headers(); return

        aesgcm = AESGCM(KEY)
        aad = wire.get("aad", "").encode("utf-8")
        nonce = base64.urlsafe_b64decode(wire["nonce_b64"])
        ct = base64.urlsafe_b64decode(wire["ciphertext_b64"])
        plaintext = aesgcm.decrypt(nonce, ct, aad)  # decrypt ONLY inside the enclave
        request = json.loads(plaintext.decode("utf-8"))
        prompt = str(request.get("prompt", ""))
        print(f"[enclave] {len(ct)} bytes ciphertext in; decrypted in-enclave; prompt={len(prompt)} chars")

        answer = _run_model(prompt)

        resp_nonce = os.urandom(12)
        resp_pt = json.dumps({"answer": answer}).encode("utf-8")
        resp_ct = aesgcm.encrypt(resp_nonce, resp_pt, aad)
        body = json.dumps({
            "alg": "AES-256-GCM",
            "aad": wire.get("aad", ""),
            "nonce_b64": base64.urlsafe_b64encode(resp_nonce).decode("utf-8"),
            "ciphertext_b64": base64.urlsafe_b64encode(resp_ct).decode("utf-8"),
        }).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8891
    out_dir = os.path.abspath(sys.argv[2]) if len(sys.argv) > 2 else os.path.join(os.path.dirname(__file__), "enclave_out")

    _write_attestation_files(out_dir)
    threading.Thread(target=_refresh_loop, args=(out_dir,), daemon=True).start()

    gpu_doc = os.path.join(out_dir, "gpu_attestation.json")
    ref_doc = os.path.join(out_dir, "reference_measurements.json")
    print(f"[enclave] confidential-inference simulator on http://127.0.0.1:{port}/infer")
    print(f"[enclave] model backend: {OLLAMA_MODEL} @ {OLLAMA_URL} (stub if unreachable)")
    print(f"[enclave] GPU measurement: {GPU_MEASUREMENT}")
    print(f"[enclave] wrote signed GPU attestation + reference to: {out_dir}")
    print("[enclave] Start AEGIS with (same key), to enforce the CPU+GPU gate:")
    print(f'    AEGIS_TEE_CONFIDENTIAL_INFERENCE_ENABLED=true \\')
    print(f'    AEGIS_TEE_CONFIDENTIAL_INFERENCE_ENDPOINT=http://127.0.0.1:{port}/infer \\')
    print(f'    AEGIS_TEE_REQUIRE_GPU_ATTESTATION=true \\')
    print(f'    AEGIS_TEE_GPU_ATTESTATION_DOC="{gpu_doc}" \\')
    print(f'    AEGIS_TEE_REFERENCE_MEASUREMENTS="{ref_doc}" \\')
    print(f'    AEGIS_TEE_SEAL_KEY_B64=$AEGIS_TEE_SEAL_KEY_B64 \\')
    print(f'    .venv/Scripts/python -m uvicorn app.main:app --port 8002')

    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()


if __name__ == "__main__":
    main()

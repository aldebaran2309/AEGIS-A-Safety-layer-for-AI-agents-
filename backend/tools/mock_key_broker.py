"""
Minimal local key-broker for production-like AEGIS testing.

This simulates a policy-bound KMS/HSM release endpoint:
  POST /release
and returns an AES-256 key envelope shape expected by AEGIS.

It is intentionally simple and is for local validation only.
It can optionally require a signed attestation token header, which helps
exercise the broker token-binding path in production-style tests.
"""

import argparse
import base64
import hashlib
import hmac
import json
import os
import sys
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any, Dict


def _new_b64url_32() -> str:
    return base64.urlsafe_b64encode(os.urandom(32)).decode("utf-8")


def _json_response(handler: BaseHTTPRequestHandler, status: int, payload: Dict[str, Any]) -> None:
    raw = json.dumps(payload, ensure_ascii=True).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(raw)))
    handler.end_headers()
    handler.wfile.write(raw)


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def _verify_broker_token(token: str, secret: str, expected_aud: str, expected_nonce: str) -> tuple[bool, str]:
    try:
        h_b64, p_b64, s_b64 = token.split(".")
    except ValueError:
        return False, "token malformed"
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    try:
        provided_sig = _b64url_decode(s_b64)
    except Exception:
        return False, "token signature decode error"
    if not hmac.compare_digest(sig, provided_sig):
        return False, "token signature invalid"
    try:
        payload = json.loads(_b64url_decode(p_b64))
    except Exception:
        return False, "token payload invalid"
    now = int(time.time())
    if int(payload.get("exp", 0)) < now:
        return False, "token expired"
    if expected_aud and str(payload.get("aud", "")) != expected_aud:
        return False, "token audience mismatch"
    if expected_nonce and str(payload.get("nonce", "")) != expected_nonce:
        return False, "token nonce mismatch"
    return True, ""


class _BrokerHandler(BaseHTTPRequestHandler):
    server_version = "AEGISMockKeyBroker/1.0"

    def do_GET(self):  # noqa: N802
        if self.path == "/health":
            _json_response(self, 200, {"status": "ok"})
            return
        _json_response(self, 404, {"error": "not found"})

    def do_POST(self):  # noqa: N802
        if self.path != "/release":
            _json_response(self, 404, {"error": "not found"})
            return

        content_length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(content_length).decode("utf-8", errors="ignore")
        try:
            payload = json.loads(raw) if raw.strip() else {}
        except Exception:
            _json_response(self, 400, {"error": "invalid json"})
            return

        att = payload.get("attestation", {}) if isinstance(payload, dict) else {}
        request_nonce = str(payload.get("request_nonce", "")).strip()
        measurement = str(att.get("measurement", "")).strip()
        att_sha = str(att.get("attestation_sha256", "")).strip()
        signer = str(att.get("signer", "")).strip()
        if not measurement or not att_sha:
            _json_response(
                self,
                403,
                {
                    "error": "attestation required",
                    "message": "missing measurement or attestation_sha256",
                },
            )
            return

        require_token = bool(getattr(self.server, "require_token", False))
        if require_token:
            header_token = str(self.headers.get("X-AEGIS-Attestation-Token", "")).strip()
            secret = str(getattr(self.server, "token_secret", ""))
            audience = str(getattr(self.server, "token_audience", ""))
            ok, reason = _verify_broker_token(
                token=header_token,
                secret=secret,
                expected_aud=audience,
                expected_nonce=request_nonce,
            )
            if not ok:
                _json_response(
                    self,
                    403,
                    {"error": "attestation token invalid", "message": reason},
                )
                return

        key_b64 = self.server.key_b64  # type: ignore[attr-defined]
        key_id = self.server.key_id  # type: ignore[attr-defined]
        _json_response(
            self,
            200,
            {
                "key_id": key_id,
                "key_b64": key_b64,
                "attestation_echo": {
                    "measurement_prefix": measurement[:24],
                    "attestation_sha256_prefix": att_sha[:24],
                    "signer": signer,
                },
                "request_nonce": request_nonce,
                "source": "mock_key_broker",
            },
        )

    def log_message(self, fmt, *args):  # noqa: A003
        sys.stdout.write("[mock-key-broker] " + (fmt % args) + "\n")


def main() -> int:
    parser = argparse.ArgumentParser(description="Run a local AEGIS mock key broker.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--key-id", default="aegis-tee-k1")
    parser.add_argument("--key-b64", default="")
    parser.add_argument("--require-token", action="store_true")
    parser.add_argument("--token-secret", default="")
    parser.add_argument("--token-audience", default="aegis-tee-key-release")
    args = parser.parse_args()

    key_b64 = (args.key_b64 or "").strip() or _new_b64url_32()
    try:
        key = base64.urlsafe_b64decode(key_b64.encode("utf-8"))
        if len(key) != 32:
            raise ValueError("key length must be 32 bytes")
    except Exception as exc:
        raise SystemExit(f"Invalid --key-b64: {exc}") from exc

    server = HTTPServer((args.host, args.port), _BrokerHandler)
    server.key_b64 = key_b64  # type: ignore[attr-defined]
    server.key_id = args.key_id  # type: ignore[attr-defined]
    server.require_token = bool(args.require_token)  # type: ignore[attr-defined]
    server.token_secret = str(args.token_secret or os.getenv("AEGIS_JIT_SECRET", ""))  # type: ignore[attr-defined]
    server.token_audience = str(args.token_audience or "aegis-tee-key-release")  # type: ignore[attr-defined]
    if server.require_token and not server.token_secret:
        raise SystemExit("token auth enabled but no token secret provided (--token-secret or AEGIS_JIT_SECRET)")

    print(f"[mock-key-broker] listening on http://{args.host}:{args.port}")
    print(f"[mock-key-broker] release endpoint: http://{args.host}:{args.port}/release")
    print(f"[mock-key-broker] key_id={args.key_id}")
    if server.require_token:
        print(f"[mock-key-broker] token auth enabled (audience={server.token_audience})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[mock-key-broker] stopping")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

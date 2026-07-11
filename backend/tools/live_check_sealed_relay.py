"""
Live Sealed-Relay check against a RUNNING AEGIS backend.

Logs in via the dev seam, reads the open-mode capability, then runs a
PII-laden prompt through `mode: "open"` and verifies from the response that:

  1. the backend is running the NEW code (sealed_relay block present),
  2. the isolation proof says mode=sealed_relay / sensitive_values_sent=0,
  3. the wire-DLP verdict is clean,
  4. the answer was re-hydrated locally (real values restored by AEGIS).

Uses only the standard library. Run from `backend/`:

    .venv\\Scripts\\python.exe tools\\live_check_sealed_relay.py
    # or another host:
    .venv\\Scripts\\python.exe tools\\live_check_sealed_relay.py http://127.0.0.1:8002
"""

import json
import sys
import urllib.error
import urllib.request

BASE = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8002").rstrip("/")
USER = "sre-lead@aegis.local"

_passed = 0
_failed = 0


def check(name, condition, detail=""):
    global _passed, _failed
    if condition:
        _passed += 1
        print(f"  [PASS] {name}")
    else:
        _failed += 1
        print(f"  [FAIL] {name}  {detail}")


def req(method, path, token=None, body=None, timeout=90):
    url = f"{BASE}{path}"
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    r = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="ignore")
        try:
            return exc.code, json.loads(raw)
        except Exception:
            return exc.code, {"raw": raw}
    except Exception as exc:
        return 0, {"error": str(exc)}


# Fake-but-realistic sensitive values. NONE of these may reach the provider.
SENSITIVE = {
    "email": "priya.sharma@examplecorp.in",
    "aadhaar": "3675 9834 6012",
    "pan": "ABCDE1234F",
    "card": "4111 1111 1111 1111",
    "phone": "+91 98765 43210",
    "password": "Hunter42Secret",
    "host": "db-prod-primary.internal",
    "ip": "10.20.30.44",
}
PROMPT = (
    f"Our customer {SENSITIVE['email']} (Aadhaar {SENSITIVE['aadhaar']}, PAN {SENSITIVE['pan']}, "
    f"phone {SENSITIVE['phone']}) was double charged on card {SENSITIVE['card']}. "
    f"The billing job runs on {SENSITIVE['host']} ({SENSITIVE['ip']}) with password={SENSITIVE['password']}. "
    "Explain briefly how to investigate the duplicate charge and what to tell the customer."
)


def main():
    print(f"== Live Sealed Relay check against {BASE} ==\n")

    print("[1] Backend reachable")
    code, health = req("GET", "/api/health")
    check("GET /api/health -> 200", code == 200, f"code={code} {health}")
    if code != 200:
        print("\nBackend not reachable — start it first:")
        print("  .venv\\Scripts\\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8002")
        sys.exit(1)

    print("[2] Dev login")
    code, login = req("POST", "/auth/dev-login", body={"username": USER})
    check("login accepted", code == 200 and login.get("access_token"), f"code={code} {login}")
    if code != 200:
        sys.exit(1)
    token = login["access_token"]

    print("[3] Open-mode capability (proves which code is running)")
    code, status = req("GET", "/api/security-agent/tee/open/status", token=token)
    check("status endpoint -> 200", code == 200, f"code={code}")
    relay = status.get("sealed_relay")
    check(
        "NEW code loaded (sealed_relay block present)",
        isinstance(relay, dict),
        "Backend is running the OLD code — restart uvicorn to load the new files.",
    )
    if not isinstance(relay, dict):
        sys.exit(1)
    check("sealed relay enabled", relay.get("enabled") is True, json.dumps(relay))
    providers = status.get("providers", {})
    provider = None
    for cand in ("openai", "gemini"):
        if providers.get(cand, {}).get("available"):
            provider = cand
            break
    for cand in ("openai", "gemini"):
        p = providers.get(cand, {})
        print(f"      {cand}: configured={p.get('configured')} available={p.get('available')} "
              f"sealed={p.get('sealed')} reasons={p.get('reason_codes')}")
    if not provider:
        check("an external provider is usable", False,
              "No API key configured/available — set AEGIS_TEE_OPENAI_API_KEY or AEGIS_TEE_GEMINI_API_KEY "
              "in backend/.env and restart. (Open mode will fall back local until then.)")
        print(f"\nSummary: {_passed} passed, {_failed} failed")
        sys.exit(1)
    print(f"      -> testing via provider: {provider}")

    print("[4] Sealed Relay round trip with PII-laden prompt")
    code, res = req(
        "POST",
        "/api/security-agent/tee/session/compute",
        token=token,
        body={"mode": "open", "provider": provider, "environment": "production", "prompt": PROMPT},
    )
    check("compute -> 200/ok", code == 200 and res.get("status") == "ok", f"code={code} {str(res)[:300]}")
    proof = res.get("isolation_proof", {}) or {}
    ext = proof.get("external", {}) or {}
    fell_back = "fell_back_local" in str(res) or ext.get("provider") in (None, "", "none")

    if fell_back and ext.get("provider") in (None, "", "none"):
        check("external provider was used", False,
              f"Relay fell back local. output starts: {str(res.get('output',''))[:200]}")
    else:
        check("proof mode is sealed_relay", ext.get("mode") == "sealed_relay", json.dumps(ext)[:300])
        check("provider named in proof", ext.get("provider") == provider, str(ext.get("provider")))
        check("sensitive_values_sent == 0", ext.get("sensitive_values_sent") == 0)
        check("vault never left boundary", ext.get("vault_left_boundary") is False)
        wire = ext.get("wire_dlp") or {}
        check("wire DLP verdict clean/cleaned", wire.get("verdict") in ("clean", "cleaned"), json.dumps(wire))
        check("no sensitive values on final wire", wire.get("sensitive_values_on_wire") == 0, json.dumps(wire))
        check("proof: sensitive_data_left_boundary is False",
              proof.get("sensitive_data_left_boundary") is False)
        check("entities were vaulted (>=6)", int(ext.get("entities_vaulted", 0)) >= 6,
              f"vaulted={ext.get('entities_vaulted')} by_type={ext.get('entities_by_type')}")

        out = res.get("output", "") or ""
        rehydrated = [k for k, v in SENSITIVE.items() if v in out]
        check("answer re-hydrated locally (real values restored where echoed)",
              len(rehydrated) >= 1, "no vaulted value appears in the answer (model may not have echoed any)")
        leftover_tokens = [w for w in out.split() if w.startswith("[") and w.rstrip(".,)]").endswith("]") is False and "]" in w]
        print(f"      answer preview: {out[:220].replace(chr(10), ' ')}")
        print(f"      re-hydrated fields seen in answer: {rehydrated}")

    print("[5] Receipt is content-free")
    sid = res.get("session_id", "")
    if sid:
        code, rec = req("GET", f"/api/security-agent/tee/session/{sid}/receipt", token=token)
        receipt = rec.get("receipt", {}) if code == 200 else {}
        blob = json.dumps(receipt)
        check("receipt fetched", code == 200, f"code={code}")
        check("receipt carries hashes, never your values",
              all(v not in blob for v in SENSITIVE.values()))

    print(f"\nSummary: {_passed} passed, {_failed} failed")
    sys.exit(1 if _failed else 0)


if __name__ == "__main__":
    main()

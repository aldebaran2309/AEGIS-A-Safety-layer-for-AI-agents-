"""
Ask the LIVE backend which security gates are ON, straight from
/api/security-agent/security/explain — bypassing the dashboard entirely.

Run from backend/:  .venv\\Scripts\\python.exe tools\\show_gates.py
"""

import json
import sys
import urllib.error
import urllib.request

BASE = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8002").rstrip("/")


def req(method, path, token=None, body=None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    r = urllib.request.Request(f"{BASE}{path}", data=data, headers=headers, method=method)
    with urllib.request.urlopen(r, timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main():
    try:
        req("GET", "/api/health")
    except Exception as exc:
        print(f"BACKEND NOT REACHABLE at {BASE} -> {exc}")
        print("Look at the 'AEGIS Backend' window: is Uvicorn running? If not, run RESTART_AEGIS.bat")
        sys.exit(1)
    print(f"backend reachable at {BASE}")

    token = req("POST", "/auth/dev-login", body={"username": "sre-lead@aegis.local"})["access_token"]
    overview = req("GET", "/api/security-agent/security/explain", token=token)["overview"]

    relay_aware = any("Sealed Relay" in str(p.get("plain", "")) + str(p.get("detail", "")) for p in overview["pillars"])
    print(f"backend build: {'NEW (relay-aware explain)' if relay_aware else 'OLD (pre-relay explain) -> restart did not load new code'}")
    print(f"gates: {overview['active_pillars']}/{overview['total_pillars']} active\n")
    for p in overview["pillars"]:
        mark = "ON " if p.get("active") else "off"
        print(f"  [{mark}] {p['title']}")
        if not p.get("active"):
            print(f"        knobs: {json.dumps(p.get('knobs', {}))}")

    status = req("GET", "/api/security-agent/tee/open/status", token=token)
    print(f"\nsealed_relay block present: {bool(status.get('sealed_relay'))}")
    chain = req("GET", "/api/security-agent/tee/attestation/chain", token=token).get("attestation_chain", {})
    print(f"attestation chain overall_valid: {chain.get('overall_valid')}")


if __name__ == "__main__":
    main()

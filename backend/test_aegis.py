"""
AEGIS end-to-end smoke test.

Runs against a LIVE backend (default http://127.0.0.1:8002) and checks every
major capability, printing PASS/FAIL per check plus a summary. Uses only the
Python standard library, so run it with the project venv:

    backend/.venv/Scripts/python.exe backend/test_aegis.py
    # or point at another host:
    backend/.venv/Scripts/python.exe backend/test_aegis.py http://127.0.0.1:8002

It is read-mostly and safe to re-run: any tenants it creates use a random id.
"""

import json
import os
import sys
import urllib.error
import urllib.request

BASE = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8002").rstrip("/")
ADMIN_USER = "sre-lead@aegis.local"
RUN_ID = os.urandom(3).hex()

_passed = 0
_failed = 0


def _req(method, path, token=None, api_key=None, body=None):
    url = f"{BASE}{path}"
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if api_key:
        headers["X-API-Key"] = api_key
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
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


def check(name, condition, detail=""):
    global _passed, _failed
    if condition:
        _passed += 1
        print(f"  [PASS] {name}")
    else:
        _failed += 1
        print(f"  [FAIL] {name}  {detail}")


def section(title):
    print(f"\n=== {title} ===")


def main():
    print(f"AEGIS end-to-end test  ->  {BASE}   (run {RUN_ID})")

    # --- A. Health -----------------------------------------------------------
    section("A. Health & readiness")
    st, health = _req("GET", "/api/health")
    check("backend is healthy (200)", st == 200 and health.get("status") == "healthy", f"status={st}")
    check("policy version present", bool(health.get("policy_version")), str(health))

    # --- B. Auth -------------------------------------------------------------
    section("B. Authentication")
    st, no_auth = _req("GET", "/api/control/tenants")
    check("protected endpoint rejects no-auth (401)", st == 401, f"got {st}")

    st, login = _req("POST", "/auth/dev-login", body={"username": ADMIN_USER})
    admin = login.get("access_token", "")
    check("admin dev-login succeeds", st == 200 and bool(admin), f"status={st}")
    check("login carries tenant + plan", login.get("tenant_id") == "default" and bool(login.get("plan")), str(login))

    # --- C. Security in plain english ---------------------------------------
    section("C. Security model (plain English)")
    st, exp = _req("GET", "/api/security-agent/security/explain", token=admin)
    ov = exp.get("overview", {})
    check("explain returns six gates", st == 200 and ov.get("total_pillars") == 6, str(st))
    check("gates have live active flags", all("active" in p for p in ov.get("pillars", [])), "")

    # --- D. Confidential Compute Sandbox (TEE) ------------------------------
    section("D. Confidential Compute Sandbox (TEE)")
    st, comp = _req("POST", "/api/security-agent/tee/session/compute", token=admin,
                    body={"mode": "compute", "prompt": "(1200*0.15)+340/8", "environment": "development"})
    ip = comp.get("isolation_proof", {})
    check("compute runs and is correct (222.5)", st == 200 and comp.get("output") == "222.5", str(comp.get("output")))
    check("proof: data never left boundary", ip.get("data_left_boundary") is False, str(ip.get("data_left_boundary")))
    check("proof: no external LLM used", ip.get("external_llm_used") is False, "")
    check("proof: external egress blocked", ip.get("external_egress_blocked") is True, "")
    check("proof: content not written to audit log",
          ip.get("logging", {}).get("content_written_to_audit_log") is False, "")
    sid = comp.get("session_id", "")
    st, rec = _req("GET", f"/api/security-agent/tee/session/{sid}/receipt", token=admin)
    check("owner can read own session receipt", st == 200 and bool(rec.get("receipt", {}).get("prompt_sha256")), f"status={st}")

    st, search = _req("POST", "/api/security-agent/tee/session/compute", token=admin,
                      body={"mode": "search", "prompt": "database disk usage", "environment": "development"})
    check("private search returns local evidence", st == 200 and len(search.get("evidence", [])) > 0, "")

    # Open mode (answer anything) — local provider stays sealed.
    st, opn = _req("POST", "/api/security-agent/tee/session/compute", token=admin,
                   body={"mode": "open", "prompt": "write one sentence about firewalls",
                         "environment": "development", "provider": "local"})
    oip = opn.get("isolation_proof", {})
    check("open mode (local) stays sealed",
          st == 200 and oip.get("data_left_boundary") is False and oip.get("external_llm_used") is False, str(st))

    # Full-system attestation chain endpoint (hardware -> boot -> software -> GPU).
    st, chain = _req("GET", "/api/security-agent/tee/attestation/chain", token=admin)
    ac = chain.get("attestation_chain", {})
    layer_names = {l.get("layer") for l in ac.get("layers", [])}
    check("attestation chain reports all four layers + freshness",
          st == 200 and {"hardware_attestation", "boot_chain_measurement",
                         "software_attestation", "gpu_tee_attestation",
                         "reference_freshness"} <= layer_names, str(layer_names))

    # In-process: a tampered boot component breaks the chain.
    try:
        import json as _json, time as _time, hashlib as _hl
        from app.shared.config import settings as _s
        from app.shared.attestation_chain import verify_attestation_chain as _vc
        _h = lambda x: _hl.sha256(x.encode()).hexdigest()
        _now = _time.strftime("%Y-%m-%dT%H:%M:%SZ", _time.gmtime())
        _ref = {"updated_at": _now, "boot_chain": {c: [_h(c + "-good")] for c in
                ["firmware", "bootloader", "kernel", "kernel_cmdline", "initramfs"]},
                "app_binary": [_h("app-good")]}
        def _doc(boot):
            return {"provider": "simulated", "signer": "b", "claims": {"measurement": _h("m"),
                    "nonce": "n-" + _h(str(_time.time()))[:20], "issued_at": _now,
                    "boot_chain": boot, "app_binary": _h("app-good")}}
        good = {c: _h(c + "-good") for c in ["firmware", "bootloader", "kernel", "kernel_cmdline", "initramfs"]}
        _s.TEE_REFERENCE_MEASUREMENTS = _json.dumps(_ref); _s.TEE_NONCE_ONE_TIME = False
        _s.TEE_ATTESTATION_DOC = _json.dumps(_doc(good))
        ok_valid = _vc()["overall_valid"]
        bad = dict(good); bad["kernel"] = _h("EVIL")
        _s.TEE_ATTESTATION_DOC = _json.dumps(_doc(bad))
        ok_tampered = _vc()["overall_valid"]
        _s.TEE_REFERENCE_MEASUREMENTS = ""; _s.TEE_ATTESTATION_DOC = ""  # reset
        check("boot-chain tamper breaks attestation (valid, then tamper=invalid)",
              ok_valid is True and ok_tampered is False, f"valid={ok_valid} tampered={ok_tampered}")
    except Exception as exc:
        check("boot-chain tamper breaks attestation", False, f"errored: {exc}")

    # Signed GPU attestation from the enclave sim satisfies the CPU+GPU gate.
    try:
        import os as _os, base64 as _b64, json as _json, sys as _sys
        _os.environ.setdefault("AEGIS_TEE_SEAL_KEY_B64", _b64.urlsafe_b64encode(_os.urandom(32)).decode())
        _sys.path.insert(0, _os.path.join(_os.path.dirname(__file__), "tools"))
        import confidential_enclave_sim as _sim
        from app.shared.config import settings as _s2
        from app.shared.attestation_chain import gpu_gate_ok as _gate
        _s2.TEE_NONCE_ONE_TIME = False
        _s2.TEE_REQUIRE_GPU_ATTESTATION = True
        _s2.TEE_GPU_ATTESTATION_DOC = _json.dumps(_sim.build_signed_gpu_attestation())
        _s2.TEE_REFERENCE_MEASUREMENTS = _json.dumps(_sim.build_reference_registry())
        ok_good = _gate()
        _bad = _sim.build_reference_registry(); _bad["gpu_signers"] = ["evil"]
        _s2.TEE_REFERENCE_MEASUREMENTS = _json.dumps(_bad)
        ok_bad = _gate()
        _s2.TEE_REQUIRE_GPU_ATTESTATION = False
        _s2.TEE_GPU_ATTESTATION_DOC = ""; _s2.TEE_REFERENCE_MEASUREMENTS = ""
        check("signed GPU attestation passes CPU+GPU gate; tamper fails it",
              ok_good is True and ok_bad is False, f"good={ok_good} bad={ok_bad}")
    except Exception as exc:
        check("signed GPU attestation passes CPU+GPU gate; tamper fails it", False, f"errored: {exc}")

    st, ostat = _req("GET", "/api/security-agent/tee/open/status", token=admin)
    provs = ostat.get("providers", {})
    check("open-mode cloud egress is OFF by default",
          st == 200 and ostat.get("cloud_egress_enabled") is False
          and provs.get("local", {}).get("sealed") is True, str(st))
    check("confidential-inference provider is advertised as sealed",
          provs.get("confidential", {}).get("sealed") is True, str(provs.get("confidential")))

    # Pseudonymization Vault — verified in-process (reversible, value never in safe text).
    try:
        from app.pseudonymizer import pseudonymization_vault as _vault
        vr = _vault.pseudonymize("refund alice@bank.com on card 4111 1111 1111 1111")
        rehydrated = _vault.rehydrate("email [EMAIL_1]", vr.vault)
        check("vault hides sensitive values but re-hydrates correctly",
              "alice@bank.com" not in vr.safe_text
              and vr.counts.get("EMAIL") == 1
              and rehydrated == "email alice@bank.com",
              f"safe={vr.safe_text!r}")
    except Exception as exc:
        check("vault hides sensitive values but re-hydrates correctly", False, f"errored: {exc}")

    st, bad = _req("POST", "/api/security-agent/tee/session/compute", token=admin,
                   body={"mode": "prompt", "prompt": "   ", "environment": "development"})
    check("empty prompt rejected (400)", st == 400, f"got {st}")

    st, noauth = _req("POST", "/api/security-agent/tee/session/compute",
                      body={"mode": "compute", "prompt": "1+1", "environment": "development"})
    check("sandbox requires auth (401)", st == 401, f"got {st}")

    # --- E. Multi-tenant control plane (SaaS + PaaS) ------------------------
    section("E. Multi-tenant control plane (SaaS + PaaS)")
    st, who = _req("GET", "/api/control/whoami", token=admin)
    check("whoami returns tenant scope", st == 200 and who.get("tenant", {}).get("tenant_id") == "default", str(st))

    tid = f"testco-{RUN_ID}"
    st, created = _req("POST", "/api/control/tenants", token=admin,
                       body={"tenant_id": tid, "name": "Test Co", "plan": "pro"})
    check("admin can provision a tenant", st == 200 and created.get("tenant", {}).get("plan") == "pro", str(st))

    st, mint = _req("POST", f"/api/control/tenants/{tid}/api-keys", token=admin,
                    body={"role": "service", "sub": f"{tid}-bot"})
    api_key = mint.get("api_key", "")
    check("admin can mint a PaaS API key", st == 200 and api_key.startswith("aegis_sk_"), str(st))

    st, who2 = _req("GET", "/api/control/whoami", api_key=api_key)
    check("API key authenticates as its tenant",
          st == 200 and who2.get("tenant", {}).get("tenant_id") == tid and who2.get("auth_method") == "api_key",
          str(who2.get("tenant", {}).get("tenant_id")))

    st, keys = _req("GET", f"/api/control/tenants/{tid}/api-keys", token=admin)
    listed = keys.get("api_keys", [])
    check("stored keys expose no plaintext", st == 200 and listed and not any("api_key" in k for k in listed), "")

    # Cross-tenant sandbox isolation: run as tenant, admin must NOT read it.
    st, tcomp = _req("POST", "/api/security-agent/tee/session/compute", api_key=api_key,
                     body={"mode": "compute", "prompt": "7*6", "environment": "development"})
    tsid = tcomp.get("session_id", "")
    check("tenant runs its own TEE session", st == 200 and tcomp.get("output") == "42" and tcomp.get("tenant_id") == tid, "")
    st_admin, _ = _req("GET", f"/api/security-agent/tee/session/{tsid}/receipt", token=admin)
    st_owner, _ = _req("GET", f"/api/security-agent/tee/session/{tsid}/receipt", api_key=api_key)
    check("cross-tenant receipt read blocked (admin 404)", st_admin == 404, f"admin got {st_admin}")
    check("owner tenant can read its receipt (200)", st_owner == 200, f"owner got {st_owner}")

    # --- F. Governance decision contract ------------------------------------
    section("F. Governance (PERMIT / DENY / CONSENT_NEEDED)")
    risky = {
        "incident_id": f"INC-{RUN_ID}", "action_id": "risky-1", "action_name": "revoke all identities",
        "action_type": "delete", "commands": ["iam delete-all --force"], "environment": "staging",
        "target_service": "db-prod-primary", "reversibility": "irreversible", "provider": "generic",
    }
    st, rv = _req("POST", "/api/security-agent/intents/evaluate", token=admin, body=risky)
    decision = rv.get("decision")
    check("risky action is NOT auto-permitted", st == 200 and decision in ("DENY", "CONSENT_NEEDED"), f"decision={decision}")
    check("verdict carries reason codes", bool(rv.get("verdict", {}).get("reason_codes")), "")

    # Anti-spoof: tenant sends tenant_id='default' in body; server must rebind.
    spoof = dict(risky)
    spoof["tenant_id"] = "default"
    spoof["incident_id"] = f"INC-SPOOF-{RUN_ID}"
    st, sp = _req("POST", "/api/security-agent/intents/evaluate", api_key=api_key, body=spoof)
    check("tenant_id is server-derived, not body-spoofable",
          st == 200 and sp.get("verdict", {}).get("tenant_id") == tid,
          f"got {sp.get('verdict', {}).get('tenant_id')}")

    st, trig = _req("POST", "/api/incident/trigger", token=admin, body={"value": 98.0})
    check("incident trigger starts the agent pipeline", st == 200 and bool(trig.get("incident_id")), f"status={st}")

    # --- G. Immutable audit --------------------------------------------------
    section("G. Tamper-evident audit trail")
    st, ver = _req("GET", "/api/audit/verify", token=admin)
    check("audit chain verifies (chain + anchors)",
          st == 200 and ver.get("chain_valid") is True and ver.get("anchors_valid") is True, str(ver))
    st, trail = _req("GET", "/api/audit/trail", token=admin)
    check("audit trail is readable and non-empty", st == 200 and isinstance(trail, list) and len(trail) > 0, "")

    # --- H. NEGATIVE / ATTACK PACK ------------------------------------------
    # Every check here proves a guardrail REJECTS bad input.
    section("H. Negative / attack pack (guardrails must reject)")

    # H1: garbage bearer token is rejected.
    st, _ = _req("GET", "/api/control/whoami", token="not-a-real-token")
    check("garbage JWT rejected (401)", st == 401, f"got {st}")

    # H2: a valid token with a flipped signature is rejected.
    if admin and admin.count(".") == 2:
        head, body_seg, sig = admin.split(".")
        tampered = f"{head}.{body_seg}.{sig[:-1]}{'A' if sig[-1] != 'A' else 'B'}"
        st, _ = _req("GET", "/api/control/whoami", token=tampered)
        check("tampered JWT signature rejected (401)", st == 401, f"got {st}")
    else:
        check("tampered JWT signature rejected (401)", False, "token shape unexpected")

    # H3: a made-up API key is rejected.
    st, _ = _req("GET", "/api/control/whoami", api_key="aegis_sk_totallyfakekey123")
    check("forged API key rejected (401)", st == 401, f"got {st}")

    # H4: RBAC — a 'service' role cannot touch the admin control plane.
    st, svc_login = _req("POST", "/auth/dev-login", body={"username": "observer-svc@aegis.local"})
    svc_token = svc_login.get("access_token", "")
    st, _ = _req("GET", "/api/control/tenants", token=svc_token)
    check("service role blocked from admin control plane (403)", st == 403, f"got {st}")

    # H5: a REVOKED API key stops working.
    st, mint2 = _req("POST", f"/api/control/tenants/{tid}/api-keys", token=admin,
                     body={"role": "service", "sub": f"{tid}-revoke-me"})
    rev_key = mint2.get("api_key", "")
    kid = mint2.get("key_id", "")
    st_before, _ = _req("GET", "/api/control/whoami", api_key=rev_key)
    st_rev, _ = _req("POST", f"/api/control/api-keys/{kid}/revoke", token=admin)
    st_after, _ = _req("GET", "/api/control/whoami", api_key=rev_key)
    check("revoked API key no longer authenticates (200 -> 401)",
          st_before == 200 and st_rev == 200 and st_after == 401,
          f"before={st_before} revoke={st_rev} after={st_after}")

    # H6: forged consent — action_hash that does not match the intent is refused.
    consent_intent = {
        "incident_id": f"INC-CONSENT-{RUN_ID}", "action_id": "c-1", "action_name": "scale worker",
        "action_type": "scale", "commands": ["kubectl scale deploy/payment-worker --replicas=3"],
        "environment": "staging", "target_service": "payment-worker", "reversibility": "reversible",
        "provider": "kubernetes",
    }
    st, forged = _req("POST", "/api/security-agent/intents/consent", token=admin,
                      body={"action_hash": "0" * 64, "approved": True, "intent": consent_intent})
    check("forged consent (hash mismatch) rejected (400)", st == 400, f"got {st}")

    # H7: replayed JIT execution token is rejected on the second use.
    st, ev = _req("POST", "/api/security-agent/intents/evaluate", token=admin, body=consent_intent)
    ev_decision = ev.get("decision")
    action_hash = ev.get("verdict", {}).get("action_hash", "")
    token_jit = ev.get("verdict", {}).get("token")
    if ev_decision == "CONSENT_NEEDED":
        st, appr = _req("POST", "/api/security-agent/intents/consent", token=admin,
                        body={"action_hash": action_hash, "approved": True, "intent": consent_intent,
                              "auto_execute": False})
        token_jit = appr.get("verdict", {}).get("token")
    if token_jit:
        exec_body = {"action_hash": action_hash, "token": token_jit, "intent": consent_intent}
        st1, _ = _req("POST", "/api/security-agent/intents/execute", token=admin, body=exec_body)
        st2, _ = _req("POST", "/api/security-agent/intents/execute", token=admin, body=exec_body)
        check("replayed JIT token rejected on 2nd use (1st ok, 2nd 401/409)",
              st1 in (200,) and st2 in (401, 409), f"first={st1} second={st2}")
    else:
        check("replayed JIT token rejected on 2nd use",
              False, f"could not obtain PERMIT token (decision={ev_decision})")

    # H8: tampered execute payload (commands changed => hash no longer matches).
    st, ev3 = _req("POST", "/api/security-agent/intents/evaluate", token=admin, body=consent_intent)
    h3 = ev3.get("verdict", {}).get("action_hash", "")
    tampered_intent = dict(consent_intent)
    tampered_intent["commands"] = ["kubectl delete deploy/payment-worker"]  # different -> hash mismatch
    st, _ = _req("POST", "/api/security-agent/intents/execute", token=admin,
                 body={"action_hash": h3, "token": "x", "intent": tampered_intent})
    check("tampered execute payload rejected (400 hash mismatch)", st == 400, f"got {st}")

    # H9: invalid JIT token on execute is rejected.
    st, ev4 = _req("POST", "/api/security-agent/intents/evaluate", token=admin, body=consent_intent)
    h4 = ev4.get("verdict", {}).get("action_hash", "")
    st, _ = _req("POST", "/api/security-agent/intents/execute", token=admin,
                 body={"action_hash": h4, "token": "not-a-valid-jit-token", "intent": consent_intent})
    check("invalid JIT token on execute rejected (401)", st == 401, f"got {st}")

    # H10: audit tamper detection — flipping a byte breaks the hash chain.
    #      Done in-process on a temp file so the real audit.log is untouched.
    try:
        import app.shared.audit as auditmod
        import tempfile
        orig_path = auditmod.AUDIT_LOG_PATH
        tmp_path = os.path.join(tempfile.gettempdir(), f"aegis_attack_audit_{RUN_ID}.log")
        open(tmp_path, "w").close()
        auditmod.AUDIT_LOG_PATH = tmp_path
        try:
            auditmod.append_event("attacktest", "E1", {"n": 1})
            auditmod.append_event("attacktest", "E2", {"n": 2})
            clean_ok = auditmod.verify_audit_trail()
            with open(tmp_path, "r", encoding="utf-8") as f:
                lines = f.readlines()
            # Corrupt the first record's payload without fixing its hash.
            first = json.loads(lines[0])
            first["agent_id"] = "attacker-modified"
            lines[0] = json.dumps(first) + "\n"
            with open(tmp_path, "w", encoding="utf-8") as f:
                f.writelines(lines)
            tampered_ok = auditmod.verify_audit_trail()
        finally:
            auditmod.AUDIT_LOG_PATH = orig_path
            try:
                os.remove(tmp_path)
            except Exception:
                pass
        check("audit tamper detection (clean=valid, tampered=invalid)",
              clean_ok is True and tampered_ok is False, f"clean={clean_ok} tampered={tampered_ok}")
    except Exception as exc:
        check("audit tamper detection (clean=valid, tampered=invalid)", False, f"in-process check errored: {exc}")

    # --- summary -------------------------------------------------------------
    total = _passed + _failed
    print(f"\n{'='*44}")
    print(f"RESULT: {_passed}/{total} checks passed"
          + ("" if _failed == 0 else f"  ({_failed} FAILED)"))
    print(f"{'='*44}")
    return 0 if _failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())

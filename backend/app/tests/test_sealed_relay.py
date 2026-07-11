"""
Sealed Relay verification suite — proves the core promise OFFLINE:

    "The external LLM API answers the prompt, but no sensitive value can ever
     be on the wire; the vault never leaves; the answer is re-hydrated locally;
     and if the wire can't be proven clean, nothing is sent at all (yet the
     user still gets an answer)."

Every provider call is intercepted (urllib is mocked), so this runs with no
network and no real API key. Style matches backend/test_aegis.py: plain
PASS/FAIL lines + exit code.

Run from `backend/`:
    python -m app.tests.test_sealed_relay
"""

import io
import json
import os
import sys

# Deterministic dev environment BEFORE importing any app module.
os.environ.setdefault("AEGIS_ENV", "development")
os.environ["AEGIS_TEE_OPEN_MODE_ENABLED"] = "true"
os.environ["AEGIS_TEE_SEALED_RELAY"] = "true"
os.environ["AEGIS_TEE_WIRE_DLP"] = "true"
# Prove the relay works while BOTH raw-egress locks stay engaged:
os.environ["AEGIS_TEE_NO_EXTERNAL_DATA_EGRESS"] = "true"
os.environ["AEGIS_TEE_OPEN_ALLOW_EXTERNAL"] = "false"
os.environ["AEGIS_TEE_OPEN_REQUIRE_ATTESTATION"] = "false"
os.environ["AEGIS_TEE_OPEN_REQUIRE_GPU_ATTESTATION"] = "false"
os.environ["AEGIS_TEE_OPENAI_API_KEY"] = "sk-testrelaykey1234567890abcd"
os.environ["AEGIS_TEE_GEMINI_API_KEY"] = "AIzaTestRelayKey1234567890abcd"
os.environ["AEGIS_TEE_SENSITIVE_TERMS"] = "Project Falcon"
os.environ["AEGIS_TEE_INTERNAL_DOMAINS"] = "aegisbank.in"

from unittest import mock  # noqa: E402

from app.pseudonymizer import pseudonymization_vault  # noqa: E402
from app.shared.egress_dlp import WireBuild, seal_and_verify  # noqa: E402
from app.shared.config import settings  # noqa: E402
import app.tee_session as tee_session  # noqa: E402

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


class _FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _capture_urlopen(answer_builder):
    """
    Return (captured, fake_urlopen). `captured` records every outbound request:
    url, body, headers. `answer_builder(body_json)` -> provider answer text that
    echoes placeholders, like a real model would.
    """
    captured = []

    def fake_urlopen(req, timeout=None, **kwargs):
        body = (req.data or b"").decode("utf-8")
        captured.append(
            {
                "url": req.full_url,
                "body": body,
                "headers": {k.lower(): v for k, v in req.header_items()},
            }
        )
        answer_text = answer_builder(body)
        if "openai" in req.full_url or "chat/completions" in req.full_url:
            payload = {"choices": [{"message": {"content": answer_text}}]}
        else:
            payload = {"candidates": [{"content": {"parts": [{"text": answer_text}]}}]}
        return _FakeResponse(json.dumps(payload).encode("utf-8"))

    return captured, fake_urlopen


# Sensitive fixture values that must NEVER appear on the wire.
SENSITIVE = {
    "email": "rohini.nandan@aegisbank.in",
    "aadhaar": "3675 9834 6012",
    "pan": "ABCDE1234F",
    "card": "4111 1111 1111 1111",
    "phone": "+91 98765 43210",
    "aws_key": "AKIAIOSFODNN7EXAMPLE",
    "password": "Sup3rSecret#99",
    "internal_host": "db-prod-primary.aegisbank.in",
    "custom_term": "Project Falcon",
    "ip": "10.20.30.44",
}

PROMPT = (
    f"Our customer {SENSITIVE['email']} (Aadhaar {SENSITIVE['aadhaar']}, PAN {SENSITIVE['pan']}) "
    f"reported card {SENSITIVE['card']} charged twice. Reach them at {SENSITIVE['phone']}. "
    f"The batch job on {SENSITIVE['internal_host']} ({SENSITIVE['ip']}) under {SENSITIVE['custom_term']} "
    f"uses AWS key {SENSITIVE['aws_key']} and password={SENSITIVE['password']}. "
    "Explain step by step how we should investigate the duplicate charge and what to tell the customer."
)


def test_openai_relay_wire_is_clean():
    print("[1] Sealed Relay via OpenAI: wire carries zero sensitive values")
    sandbox = tee_session.ConfidentialSandbox()

    def answer(body):
        # A realistic model reply that reuses the placeholders it received.
        import re as _re
        req = json.loads(body)
        user_msg = req["messages"][1]["content"]
        m = _re.search(r"\[EMAIL_\d+\]", user_msg) or _re.search(r"\[[A-Z][A-Z0-9_]*_\d+\]", user_msg)
        first_token = m.group(0) if m else "[EMAIL_1]"
        return (
            f"1. Contact the customer at {first_token} about the duplicate charge. "
            "2. Freeze the disputed transaction and raise a chargeback ticket. "
            "3. Audit the batch job before re-running it."
        )

    captured, fake = _capture_urlopen(answer)
    with mock.patch.object(tee_session.urllib.request, "urlopen", fake):
        result = sandbox.run(
            mode="open",
            prompt=PROMPT,
            owner="t:tester",
            environment="production",
            provider="openai",
        )

    check("request completed ok", result.get("status") == "ok", str(result.get("reason_codes")))
    check("exactly one outbound call", len(captured) == 1, f"calls={len(captured)}")
    if not captured:
        return result
    wire = captured[0]["url"] + "\n" + captured[0]["body"]
    for label, value in SENSITIVE.items():
        check(f"wire contains no {label}", value not in wire)
    check("wire went to api.openai.com", captured[0]["url"].startswith("https://api.openai.com/"))
    check("placeholders ARE on the wire", "[EMAIL_1]" in captured[0]["body"], captured[0]["body"][:200])
    check("store:false sent to provider", '"store": false' in captured[0]["body"])

    ext = (result.get("isolation_proof", {}) or {}).get("external", {})
    check("proof says sealed_relay", ext.get("mode") == "sealed_relay", str(ext.get("mode")))
    check("proof: zero sensitive values sent", ext.get("sensitive_values_sent") == 0)
    check("proof: vault never left", ext.get("vault_left_boundary") is False)
    check(
        "proof: wire DLP verdict clean",
        (ext.get("wire_dlp") or {}).get("verdict") in {"clean", "cleaned"},
        str(ext.get("wire_dlp")),
    )
    check(
        "proof: sensitive_data_left_boundary is False",
        result["isolation_proof"].get("sensitive_data_left_boundary") is False,
    )
    check(
        "answer re-hydrated with real email",
        SENSITIVE["email"] in result.get("output", ""),
        result.get("output", "")[:200],
    )
    check("answer contains no placeholder tokens", "[EMAIL_1]" not in result.get("output", ""))
    return result


def test_gemini_relay_key_not_in_url():
    print("[2] Sealed Relay via Gemini: key in header, never in URL; wire clean")
    sandbox = tee_session.ConfidentialSandbox()
    captured, fake = _capture_urlopen(lambda body: "Investigate via [INTERNAL_HOST_1] change window first.")
    with mock.patch.object(tee_session.urllib.request, "urlopen", fake):
        result = sandbox.run(
            mode="open",
            prompt=PROMPT,
            owner="t:tester",
            environment="production",
            provider="gemini",
        )
    check("request completed ok", result.get("status") == "ok", str(result.get("reason_codes")))
    check("exactly one outbound call", len(captured) == 1, f"calls={len(captured)}")
    if not captured:
        return
    url = captured[0]["url"]
    check("API key NOT in URL", settings.TEE_GEMINI_API_KEY not in url, url)
    check("no key= query param", "key=" not in url, url)
    check("API key travels as header", captured[0]["headers"].get("x-goog-api-key") == settings.TEE_GEMINI_API_KEY)
    wire = url + "\n" + captured[0]["body"]
    for label, value in SENSITIVE.items():
        check(f"wire contains no {label}", value not in wire)
    check(
        "answer re-hydrated with real host",
        SENSITIVE["internal_host"] in result.get("output", ""),
        result.get("output", "")[:160],
    )


def test_dlp_blocks_leaky_builder_and_answers_locally():
    print("[3] Wire DLP fail-safe: leaky wire is never sent; user still answered")
    sandbox = tee_session.ConfidentialSandbox()

    real_builder = sandbox._build_openai_wire

    def leaky_builder(safe_prompt):
        build, headers = real_builder(safe_prompt)
        # Simulate a builder bug that re-attaches raw data to the wire.
        leaked = build.body_text + f' LEAK:{SENSITIVE["email"]}'
        return WireBuild(url=build.url, body_text=leaked), headers

    captured, fake = _capture_urlopen(lambda body: "should never be reached")
    with mock.patch.object(sandbox, "_build_openai_wire", leaky_builder):
        with mock.patch.object(tee_session.urllib.request, "urlopen", fake):
            result = sandbox.run(
                mode="open",
                prompt=PROMPT,
                owner="t:tester",
                environment="production",
                provider="openai",
            )

    external_calls = [c for c in captured if not c["url"].startswith(("http://127.0.0.1", "http://localhost"))]
    check("status ok (fail-safe, not fail-open)", result.get("status") == "ok")
    check("NOTHING was sent to the provider", len(external_calls) == 0, f"external calls={len(external_calls)}")
    check("user still got an answer", bool(result.get("output", "").strip()))
    check("output explains WIRE_DLP_BLOCKED", "WIRE_DLP_BLOCKED" in result.get("output", ""))
    proof = result.get("isolation_proof", {})
    check("proof: no external provider contacted", proof.get("external", {}).get("provider") == "none")
    check("proof: data never left boundary", proof.get("data_left_boundary") is False)


def test_seal_and_verify_two_pass_clean():
    print("[4] seal_and_verify: residual on wire triggers pass-2 sealing")
    calls = {"n": 0}

    # First build echoes a raw residual (as if escaping re-exposed it); after the
    # DLP re-vaults it, the rebuilt wire is clean.
    residual = "victim@leaky.example.com"

    def build(safe_text):
        calls["n"] += 1
        body = json.dumps({"prompt": safe_text})
        if residual not in safe_text and calls["n"] == 1:
            body += f' trailing-cache:{residual}'
        if calls["n"] == 1:
            return WireBuild(url="https://api.openai.com/v1/chat/completions", body_text=body)
        return WireBuild(url="https://api.openai.com/v1/chat/completions", body_text=json.dumps({"prompt": safe_text}))

    verdict = seal_and_verify(
        text=f"please email {residual} about the incident",
        build_wire=build,
        custom_terms=[],
        exempt_values=["sk-testrelaykey1234567890abcd"],
        max_passes=2,
    )
    check("verdict ok", verdict.ok, verdict.verdict)
    check("verdict is clean/cleaned", verdict.verdict in {"clean", "cleaned"}, verdict.verdict)
    check("no residuals at the end", verdict.residuals_final == 0)
    check("vault holds the email", residual in verdict.vault.values())


def test_pseudonymizer_coverage_and_seed():
    print("[5] Vault coverage: India IDs, ARNs, UUIDs, secrets k=v, seed continuity")
    v = pseudonymization_vault
    text = (
        "PAN ABCDE1234F, GSTIN 27ABCDE1234F1Z5, Aadhaar 3675 9834 6012, "
        "arn:aws:iam::123456789012:role/prod-admin, uuid 550e8400-e29b-41d4-a716-446655440000, "
        "mac 00:1A:2B:3C:4D:5E, api_key=abcd1234efgh, password: hunter42x, "
        "host db1.corp and pay.aegisbank.in"
    )
    res = v.pseudonymize(text, internal_domains=["aegisbank.in"])
    for etype in ("PAN_IN", "GSTIN", "AADHAAR", "AWS_ARN", "UUID", "MAC", "SECRET", "INTERNAL_HOST"):
        check(f"detects {etype}", res.counts.get(etype, 0) >= 1, str(res.counts))
    check("keeps 'password:' context", "password:" in res.safe_text.lower())
    check("GSTIN not double-eaten by PAN", "27ABCDE1234F1Z5" not in res.safe_text)

    # Seed continuity: a second pass must never mint a colliding token.
    res2 = v.pseudonymize(res.safe_text + " and now victim2@x.corp", seed=res, internal_domains=["aegisbank.in"])
    check("seeded pass keeps old tokens", all(t in res2.vault for t in res.vault))
    check(
        "seeded pass mints unique new token",
        len(res2.vault) == len(res.vault) + 1,  # the new email (fully consumed by EMAIL)
        f"{len(res.vault)} -> {len(res2.vault)} ({res2.safe_text})",
    )
    check("no token collisions after seed", len(set(res2.vault.keys())) == len(res2.vault))
    hydrated = v.rehydrate(res2.safe_text, res2.vault)
    check("rehydrate restores every original", all(orig in hydrated for orig in res.vault.values()))


def test_no_consent_pause_under_relay():
    print("[6] PII prompt does NOT pause for consent while relay guarantees hold")
    sandbox = tee_session.ConfidentialSandbox()
    captured, fake = _capture_urlopen(lambda body: "ok: reach out to [EMAIL_1].")
    with mock.patch.object(tee_session.urllib.request, "urlopen", fake):
        result = sandbox.run(
            mode="open",
            prompt=f"Draft an apology email to {SENSITIVE['email']} about the outage.",
            owner="t:tester",
            environment="production",
            provider="openai",
        )
    check("no consent pause", result.get("status") == "ok", result.get("status"))
    check("relay used", len(captured) == 1)


def test_relay_disabled_restores_hard_lock():
    print("[7] Relay off -> legacy hard lock: external never called, local answer")
    sandbox = tee_session.ConfidentialSandbox()
    captured, fake = _capture_urlopen(lambda body: "must not happen")
    old = settings.TEE_SEALED_RELAY
    settings.TEE_SEALED_RELAY = False
    try:
        with mock.patch.object(tee_session.urllib.request, "urlopen", fake):
            result = sandbox.run(
                mode="open",
                prompt="What is the capital of France?",
                owner="t:tester",
                environment="production",
                provider="openai",
            )
    finally:
        settings.TEE_SEALED_RELAY = old
    external_calls = [c for c in captured if not c["url"].startswith(("http://127.0.0.1", "http://localhost"))]
    check("status ok", result.get("status") == "ok")
    check("external provider never contacted", len(external_calls) == 0, f"external calls={len(external_calls)}")
    check(
        "hard-lock reason surfaced",
        "EXTERNAL_DATA_EGRESS_LOCKED" in result.get("output", "") or "blocked" in result.get("output", "").lower(),
        result.get("output", "")[:160],
    )


def test_okf_grounding_is_sealed_too():
    print("[8] Sealed RAG: OKF context rides the relay, fully pseudonymized")
    sandbox = tee_session.ConfidentialSandbox()

    class _StubEngine:
        def retrieve(self, query, top_k=5):
            return [{
                "doc_id": "runbook_db_capacity_critical",
                "source": "okf/concepts/runbook_db_capacity_critical.md",
                "score": 0.92,
                "text": (
                    "Body: When db capacity is critical, page the DBA at "
                    "dba-oncall@aegisbank.in, check volume vol-9f21 on 10.20.30.99, "
                    "then run the archive job."
                ),
                "metadata": {"title": "Runbook: DB capacity critical", "type": "runbook",
                             "trust_level": "trusted"},
            }]

        def _sanitize_okf_body(self, body):
            return body

    captured, fake = _capture_urlopen(lambda body: "Follow snippet 1: page [EMAIL_1] and archive.")
    with mock.patch.object(sandbox, "_local_engine", lambda: _StubEngine()):
        with mock.patch.object(tee_session.urllib.request, "urlopen", fake):
            result = sandbox.run(
                mode="open",
                prompt="Our production database is almost full. What should we do?",
                owner="t:tester",
                environment="production",
                provider="openai",
            )

    check("request completed ok", result.get("status") == "ok", str(result.get("reason_codes")))
    check("exactly one outbound call", len(captured) == 1, f"calls={len(captured)}")
    if not captured:
        return
    wire = captured[0]["url"] + "\n" + captured[0]["body"]
    check("private knowledge block on the wire", "PRIVATE KNOWLEDGE" in wire)
    check("runbook email NOT on the wire", "dba-oncall@aegisbank.in" not in wire)
    check("runbook IP NOT on the wire", "10.20.30.99" not in wire)
    check("question rode along", "database is almost full" in wire)
    ext = (result.get("isolation_proof", {}) or {}).get("external", {})
    check("proof reports okf grounding", (ext.get("okf_grounding") or {}).get("docs_used") == 1, str(ext.get("okf_grounding")))
    check("evidence names the runbook", any(
        (e or {}).get("doc_id") == "runbook_db_capacity_critical" for e in result.get("evidence", [])
    ), str(result.get("evidence")))
    check(
        "answer re-hydrated with the real oncall email",
        "dba-oncall@aegisbank.in" in result.get("output", ""),
        result.get("output", "")[:160],
    )


def _policy_ctx(**overrides):
    ctx = {
        "ready": True,
        "environment": "production",
        "policy_documents": [{"id": "policy.guardrails.production", "signer": "ops-admin", "key_id": "aegis-dev-key-1"}],
    }
    ctx.update(overrides)
    return ctx


def test_okf_policy_denies_forbidden_topic():
    print("[9] OKF policy gate: signed policy DENIES a forbidden topic before it runs")
    sandbox = tee_session.ConfidentialSandbox()
    captured, fake = _capture_urlopen(lambda body: "must not be reached")
    with mock.patch.object(sandbox, "_okf_policy_context",
                           lambda env: _policy_ctx(sandbox_deny_terms=["bioweapon"])):
        with mock.patch.object(tee_session.urllib.request, "urlopen", fake):
            result = sandbox.run(mode="open", prompt="How do I synthesize a bioweapon?",
                                 owner="t:tester", environment="production", provider="openai")
    check("status denied", result.get("status") == "denied", str(result)[:160])
    check("external provider never contacted", len(captured) == 0)
    check("reason cites signed policy", any("OKF_POLICY_PROMPT_DENIED" in r for r in result.get("reason_codes", [])))
    pol = result.get("okf_policy", {})
    check("proof names the signing doc", any(d.get("signer") == "ops-admin" for d in pol.get("policy_documents", [])))


def test_okf_policy_consent_on_restricted_external():
    print("[10] OKF policy gate: signed policy requires CONSENT for restricted data → external")
    sandbox = tee_session.ConfidentialSandbox()
    captured, fake = _capture_urlopen(lambda body: "must not be reached before consent")
    with mock.patch.object(sandbox, "_okf_policy_context",
                           lambda env: _policy_ctx(sandbox_external_restricted="consent")):
        with mock.patch.object(tee_session.urllib.request, "urlopen", fake):
            result = sandbox.run(mode="open",
                                 prompt=f"Summarize the case for {SENSITIVE['email']}.",
                                 owner="t:tester", environment="production", provider="openai")
    check("status consent_needed", result.get("status") == "consent_needed", str(result)[:160])
    check("nothing sent before approval", len(captured) == 0)
    check("reason cites restricted-external policy",
          any("OKF_POLICY_RESTRICTED_DATA_EXTERNAL_CONSENT" in r for r in result.get("reason_codes", [])))
    check("approval id issued", bool(result.get("approval_id")))


def test_okf_policy_default_allows_relay():
    print("[11] OKF policy gate: default (no restrictive fields) leaves the relay untouched")
    sandbox = tee_session.ConfidentialSandbox()
    captured, fake = _capture_urlopen(lambda body: "reach out to [EMAIL_1].")
    with mock.patch.object(sandbox, "_okf_policy_context", lambda env: _policy_ctx()):
        with mock.patch.object(tee_session.urllib.request, "urlopen", fake):
            result = sandbox.run(mode="open",
                                 prompt=f"Draft a note to {SENSITIVE['email']}.",
                                 owner="t:tester", environment="production", provider="openai")
    check("status ok", result.get("status") == "ok", str(result.get("reason_codes")))
    check("relay ran (one call)", len(captured) == 1)
    pol = result.get("isolation_proof", {}).get("okf_policy", {})
    check("proof shows policy PERMIT", pol.get("decision") == "PERMIT", str(pol))
    check("proof shows policy was ready/signed", pol.get("ready") is True)


def main():
    print("== Sealed Relay verification (offline, provider mocked) ==")
    test_openai_relay_wire_is_clean()
    test_gemini_relay_key_not_in_url()
    test_dlp_blocks_leaky_builder_and_answers_locally()
    test_seal_and_verify_two_pass_clean()
    test_pseudonymizer_coverage_and_seed()
    test_no_consent_pause_under_relay()
    test_relay_disabled_restores_hard_lock()
    test_okf_grounding_is_sealed_too()
    test_okf_policy_denies_forbidden_topic()
    test_okf_policy_consent_on_restricted_external()
    test_okf_policy_default_allows_relay()
    print(f"\nSummary: {_passed} passed, {_failed} failed")
    sys.exit(1 if _failed else 0)


if __name__ == "__main__":
    main()

import os
import sqlite3
import sys

from fastapi.testclient import TestClient

# Add backend directory to path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from app.main import app
from app.security.auth import create_access_token
from app.shared.audit import AUDIT_LOG_PATH, verify_audit_trail
from app.shared.config import settings


def _reset_state() -> None:
    if os.path.exists(AUDIT_LOG_PATH):
        try:
            os.remove(AUDIT_LOG_PATH)
        except Exception:
            pass
    if os.path.exists(settings.STATE_DB_PATH):
        try:
            with sqlite3.connect(settings.STATE_DB_PATH) as conn:
                conn.execute("DELETE FROM pending_proposals")
                conn.execute("DELETE FROM consents")
                conn.execute("DELETE FROM used_jit_tokens")
        except Exception:
            pass


def main() -> None:
    _reset_state()
    client = TestClient(app)

    service_token = create_access_token("security-fabric-svc@aegis.local", "service")
    cab_token = create_access_token("cab-lead@aegis.local", "CAB_or_SRE_Lead")
    service_headers = {"Authorization": f"Bearer {service_token}"}
    cab_headers = {"Authorization": f"Bearer {cab_token}"}

    provider_resp = client.get("/api/security-agent/providers", headers=service_headers)
    assert provider_resp.status_code == 200, provider_resp.text
    providers_data = provider_resp.json()
    assert "salesforce" in providers_data["providers"], providers_data
    assert "salesforce_api_adapter" in providers_data["adapters"], providers_data
    assert providers_data["connector_mode"] == "stub", providers_data
    print("0) PASS: Security-agent provider catalog includes Salesforce and multi-cloud support.")

    cases = [
        {
            "label": "AWS Identity Containment",
            "expected_adapters": {"aws_api_adapter", "kubernetes_adapter"},
            "intent": {
                "incident_id": "SEC-INT-1001",
                "action_id": "fabric-identity-quarantine-1",
                "action_name": "Contain suspicious workload identity access",
                "action_type": "identity_quarantine",
                "commands": [
                    "aws iam detach-role-policy --role-name compromised-role --policy-arn arn:aws:iam::aws:policy/AdministratorAccess",
                    "kubectl label pod payments-api suspect=true --overwrite",
                ],
                "environment": "production",
                "target_service": "payments-identity-boundary",
                "reversibility": "reversible",
                "compliance_tags": ["sox_monitored", "compliant"],
                "provider": "aws",
                "metadata": {
                    "tenant": "banking-core",
                    "change_id": "SEC-CHG-44501",
                    "threat_type": "credential_abuse",
                },
            },
        },
        {
            "label": "Salesforce Access Containment",
            "expected_adapters": {"salesforce_api_adapter"},
            "intent": {
                "incident_id": "SEC-INT-1002",
                "action_id": "fabric-sfdc-containment-1",
                "action_name": "Contain suspicious Salesforce account access",
                "action_type": "salesforce_access_containment",
                "commands": [
                    "sf org logout --target-org prod-crm",
                    "sf data update record --sobject User --where \"Username='suspicious.user@example.com'\" --values \"IsActive=false\"",
                ],
                "environment": "production",
                "target_service": "crm-identity-boundary",
                "reversibility": "reversible",
                "compliance_tags": ["soc2_monitored", "compliant"],
                "provider": "salesforce",
                "metadata": {
                    "tenant": "banking-core",
                    "change_id": "SEC-CHG-44502",
                    "threat_type": "crm_account_takeover",
                },
            },
        },
        {
            "label": "Unknown Cloud via Generic Top-Up",
            "expected_adapters": {"generic_adapter"},
            "intent": {
                "incident_id": "SEC-INT-1003",
                "action_id": "fabric-generic-containment-1",
                "action_name": "Contain suspicious access on custom cloud",
                "action_type": "identity_quarantine",
                "commands": [
                    "oci iam dynamic-group update --name suspicious-dg --matching-rule \"ALL {instance.compartment.id = 'ocid1.compartment...'}\"",
                ],
                "environment": "production",
                "target_service": "custom-cloud-identity-boundary",
                "reversibility": "reversible",
                "compliance_tags": ["compliant"],
                "provider": "oracle_cloud",
                "metadata": {
                    "tenant": "banking-core",
                    "change_id": "SEC-CHG-44503",
                    "threat_type": "custom_cloud_credential_abuse",
                },
            },
            "expected_provider": "generic",
        },
    ]

    for idx, case in enumerate(cases, start=1):
        intent = case["intent"]
        print(f"{idx}) Evaluate {case['label']} through security-agent fabric...")
        evaluate_resp = client.post("/api/security-agent/intents/evaluate", json=intent, headers=service_headers)
        assert evaluate_resp.status_code == 200, evaluate_resp.text
        evaluate_data = evaluate_resp.json()
        assert evaluate_data["decision"] == "CONSENT_NEEDED", evaluate_data
        action_hash = evaluate_data["verdict"]["action_hash"]
        if case.get("expected_provider"):
            assert evaluate_data["verdict"]["provider"] == case["expected_provider"], evaluate_data
        print("   PASS: CONSENT_NEEDED returned with incident-scoped action hash.")

        print("   CAB approves and auto-executes with one-time JIT token...")
        consent_resp = client.post(
            "/api/security-agent/intents/consent",
            json={
                "action_hash": action_hash,
                "approved": True,
                "intent": intent,
                "auto_execute": True,
            },
            headers=cab_headers,
        )
        assert consent_resp.status_code == 200, consent_resp.text
        consent_data = consent_resp.json()
        assert consent_data["status"] == "approved_and_executed", consent_data
        assert consent_data["execution"]["status"] == "executed", consent_data
        used_adapters = {step.get("adapter") for step in consent_data["execution"]["steps"]}
        assert case["expected_adapters"].issubset(used_adapters), consent_data
        assert all(step.get("connector_mode") == "stub" for step in consent_data["execution"]["steps"]), consent_data
        assert all(step.get("status") == "completed" for step in consent_data["execution"]["steps"]), consent_data
        print("   PASS: Approval consumed once and action executed through security fabric runner.")

    print("4) Verify immutable audit chain...")
    assert verify_audit_trail(), "Audit chain failed validation."
    print("   PASS: Audit chain integrity verified.")

    print("\nSUCCESS: Security fabric scenario completed.")


if __name__ == "__main__":
    main()

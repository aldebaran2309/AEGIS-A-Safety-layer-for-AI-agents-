import asyncio
import os
import sys
import sqlite3

# Add backend directory to path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from app.shared.bus import bus
from app.shared.audit import verify_audit_trail, AUDIT_LOG_PATH
from app.shared.config import settings
from app.governance.pep import record_consent, evaluate_action
from app.agents.observer import ObserverAgent

# Global state to record outcome
incident_status = {
    "verdicts": [],
    "closed": False,
    "success": False
}

async def monitor_bus(event):
    event_type = event["event_type"]
    sender = event["sender"]
    data = event["data"]
    
    print(f"[BUS EVENT] {sender} -> {event_type}")
    
    if event_type == "GOVERNANCE_VERDICT":
        verdict = data["verdict"]
        print(f"   Verdict for {verdict['action_name']}: {verdict['decision']}")
        incident_status["verdicts"].append(verdict)
        
    elif event_type == "REMEDIATION_PROPOSED":
        # Simulating human approval in CAB/SRE Console for Action B
        action = data["action"]
        verdict = data["verdict"]
        print(f"\n[HUMAN GATEWAY] Action '{action['name']}' requires consent. Approving now...")
        
        # 1. Record consent
        record_consent(
            verdict["action_hash"],
            "CLI-Test-Approver",
            True,
            incident_id=data["incident_id"],
            action_id=action["id"],
        )
        
        # 2. Recheck PEP to get JIT token
        permit_verdict = evaluate_action(
            action_id=action["id"],
            action_name=action["name"],
            action_type=action["type"],
            commands=action["commands"],
            environment="production",
            target_service="db-prod-primary",
            reversibility=action["reversibility"],
            compliance_tags=action["compliance_tags"],
            incident_id=data["incident_id"],
        )
        
        # 3. Publish REMEDIATION_APPROVED
        await bus.publish(
            event_type="REMEDIATION_APPROVED",
            sender="ConsentGateway",
            data={
                "incident_id": data["incident_id"],
                "action": action,
                "verdict": permit_verdict,
                "simulate_slo_fail": False
            }
        )
        
    elif event_type == "ORCHESTRATOR_STEP":
        print(f"   Execution: {data['message']}")
        
    elif event_type == "SLO_VERIFICATION":
        print(f"   SLO Check: Passed={data['passed']}, Disk Usage={data['value']}%")
        
    elif event_type == "INCIDENT_CLOSED":
        print(f"[STATUS] Incident closed. Success: {data['success']}\n")
        incident_status["closed"] = True
        incident_status["success"] = data["success"]

async def run_test():
    # Ensure clean audit log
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

    # Subscribe monitoring routine
    bus.register_global_listener(monitor_bus)
    
    print("==================================================")
    print("AEGIS INTEGRATION SCENARIO TESTING")
    print("==================================================")
    
    # 1. Start Observer Anomaly Detection
    observer = ObserverAgent()
    print("1. Injecting Alert: Production DB disk capacity at 98%...")
    await observer.detect_anomaly({"value": 98})
    
    # 2. Wait for async agent loops to complete
    timeout = 15
    start_time = asyncio.get_event_loop().time()
    while not incident_status["closed"] and (asyncio.get_event_loop().time() - start_time) < timeout:
        await asyncio.sleep(0.5)
        
    if not incident_status["closed"]:
        print("FAIL: Scenario timed out.")
        sys.exit(1)
        
    # 3. Validate results
    print("==================================================")
    print("VERIFICATION RESULTS")
    print("==================================================")
    
    # Validate Action A blocked
    verdict_a = next((v for v in incident_status["verdicts"] if "unsafe" in v["action_id"]), None)
    if verdict_a and verdict_a["decision"] == "DENY":
        print("PASS: Unsafe Action A was correctly DENIED by policy engine.")
    else:
        print("FAIL: Action A was not correctly denied.")
        sys.exit(1)

    # Validate Action B approved and executed
    print("DEBUG VERDICTS IN TEST:", incident_status["verdicts"])
    verdict_b = next((v for v in incident_status["verdicts"] if "safe" in v["action_id"] and "unsafe" not in v["action_id"]), None)
    if verdict_b and verdict_b["decision"] == "CONSENT_NEEDED":
        print("PASS: Action B correctly flagged as CONSENT_NEEDED.")
    else:
        print("FAIL: Action B was not flagged as CONSENT_NEEDED.")
        sys.exit(1)
        
    if incident_status["success"]:
        print("PASS: Remediation executed successfully and SLO verified.")
    else:
        print("FAIL: Remediation failed to execute successfully.")
        sys.exit(1)
        
    # 4. Verify Audit Trail cryptographic hashes
    is_audit_valid = verify_audit_trail()
    if is_audit_valid:
        print("PASS: Immutable cryptographic audit trail verified successfully (all block links intact).")
    else:
        print("FAIL: Audit trail failed validation.")
        sys.exit(1)

    print("\nSUCCESS: All integration checks completed successfully!")

if __name__ == "__main__":
    # Ensure modules are imported to register subscriptions
    import app.agents.diagnostician
    import app.agents.strategist
    import app.agents.remediator
    import app.agents.communicator
    
    asyncio.run(run_test())

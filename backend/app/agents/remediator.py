import asyncio
from app.shared.bus import bus
from app.shared.audit import append_event
from app.governance.pep import (
    generate_action_hash,
    is_jit_token_replayed,
    mark_jit_token_used,
    verify_jit_token,
)
from app.execution.orchestrator import orchestrator_run

class RemediatorAgent:
    def __init__(self):
        self.name = "RemediatorAgent"

    async def handle_remediation_approved(self, event: dict):
        sender = event.get("sender")
        data = event["data"]
        incident_id = data["incident_id"]
        action = data["action"]
        verdict = data["verdict"]
        token = verdict.get("token") or data.get("token")
        simulate_slo_fail = data.get("simulate_slo_fail", False)
        tenant_id = (
            verdict.get("tenant_id")
            or (data.get("metadata", {}) or {}).get("tenant_id")
            or "default"
        )

        # Simulating startup delay
        await asyncio.sleep(0.5)

        # 1. Flow integrity guardrails before token validation.
        if sender != "ConsentGateway":
            error_msg = "EXECUTION BLOCKED: REMEDIATION_APPROVED events must originate from ConsentGateway."
            append_event(
                agent_id=self.name,
                event_type="EXECUTION_BLOCKED",
                details={"incident_id": incident_id, "action_id": action["id"], "reason": error_msg},
                action_hash=verdict.get("action_hash", ""),
            )
            await bus.publish(
                event_type="EXECUTION_BLOCKED",
                sender=self.name,
                data={"incident_id": incident_id, "reason": error_msg},
            )
            return

        if verdict.get("decision") != "PERMIT":
            error_msg = f"EXECUTION BLOCKED: Verdict '{verdict.get('decision')}' is not executable."
            append_event(
                agent_id=self.name,
                event_type="EXECUTION_BLOCKED",
                details={"incident_id": incident_id, "action_id": action["id"], "reason": error_msg},
                action_hash=verdict.get("action_hash", ""),
            )
            await bus.publish(
                event_type="EXECUTION_BLOCKED",
                sender=self.name,
                data={"incident_id": incident_id, "reason": error_msg},
            )
            return

        canonical_hash = generate_action_hash(action["id"], action.get("commands", []))
        if canonical_hash != verdict.get("action_hash"):
            error_msg = (
                "EXECUTION BLOCKED: Action payload does not match the governance-approved action hash."
            )
            append_event(
                agent_id=self.name,
                event_type="EXECUTION_BLOCKED",
                details={"incident_id": incident_id, "action_id": action["id"], "reason": error_msg},
                action_hash=verdict.get("action_hash", ""),
            )
            await bus.publish(
                event_type="EXECUTION_BLOCKED",
                sender=self.name,
                data={"incident_id": incident_id, "reason": error_msg},
            )
            return

        if is_jit_token_replayed(token or ""):
            error_msg = "EXECUTION BLOCKED: JIT token replay detected for this action."
            append_event(
                agent_id=self.name,
                event_type="EXECUTION_BLOCKED",
                details={"incident_id": incident_id, "action_id": action["id"], "reason": error_msg},
                action_hash=verdict["action_hash"],
            )
            await bus.publish(
                event_type="EXECUTION_BLOCKED",
                sender=self.name,
                data={"incident_id": incident_id, "reason": error_msg},
            )
            return

        # 2. PEP Verification: Verify the JWT JIT token.
        is_token_valid = verify_jit_token(
            token or "",
            verdict["action_hash"],
            incident_id=incident_id,
            action_id=action["id"],
            tenant_id=tenant_id,
        )
        
        if not is_token_valid:
            error_msg = "JIT CREDENTIAL VERIFICATION FAILED: Unauthorized action request or expired token. Refusing execution."
            append_event(
                agent_id=self.name,
                event_type="EXECUTION_BLOCKED",
                details={"incident_id": incident_id, "action_id": action["id"], "reason": error_msg},
                action_hash=verdict["action_hash"]
            )
            await bus.publish(
                event_type="EXECUTION_BLOCKED",
                sender=self.name,
                data={"incident_id": incident_id, "reason": error_msg}
            )
            return

        token_marked = mark_jit_token_used(
            token=token or "",
            action_hash=verdict["action_hash"],
            incident_id=incident_id,
            action_id=action["id"],
            tenant_id=tenant_id,
        )
        if not token_marked:
            error_msg = "EXECUTION BLOCKED: JIT token replay detected during durable mark operation."
            append_event(
                agent_id=self.name,
                event_type="EXECUTION_BLOCKED",
                details={"incident_id": incident_id, "action_id": action["id"], "reason": error_msg},
                action_hash=verdict["action_hash"],
            )
            await bus.publish(
                event_type="EXECUTION_BLOCKED",
                sender=self.name,
                data={"incident_id": incident_id, "reason": error_msg},
            )
            return

        # 3. Token verified! Log JIT access approval.
        append_event(
            agent_id=self.name,
            event_type="JIT_CREDENTIALS_ACCEPTED",
            details={"incident_id": incident_id, "action_id": action["id"]},
            action_hash=verdict["action_hash"]
        )
        await bus.publish(
            event_type="JIT_CREDENTIALS_ACCEPTED",
            sender=self.name,
            data={"incident_id": incident_id, "action_id": action["id"]}
        )

        # 4. Call Orchestrator to execute action commands.
        await orchestrator_run(incident_id, action, verdict, simulate_slo_fail)

# Initialize and subscribe remediator
remediator = RemediatorAgent()
bus.subscribe("REMEDIATION_APPROVED", remediator.handle_remediation_approved)

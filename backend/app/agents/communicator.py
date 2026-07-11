from app.shared.bus import bus
from app.shared.audit import append_event

class CommunicatorAgent:
    def __init__(self):
        self.name = "CommunicatorAgent"

    async def send_slack_update(self, text: str, incident_id: str, channel: str = "#sre-alerts"):
        payload = {
            "incident_id": incident_id,
            "channel": channel,
            "text": text,
        }
        # Publish notification for dashboard consumption
        await bus.publish(
            event_type="SLACK_NOTIFICATION",
            sender=self.name,
            data=payload
        )
        
        # Log communicator output
        append_event(
            agent_id=self.name,
            event_type="SLACK_UPDATE_SENT",
            details=payload
        )

    async def on_incident_detected(self, event: dict):
        d = event["data"]
        await self.send_slack_update(
            text=f"🚨 *[SEV-1 ALERT]*: Production DB at {d['value']}% capacity! Incident ID: `{d['incident_id']}`. Observer Agent has registered the anomaly.",
            incident_id=d["incident_id"]
        )

    async def on_incident_diagnosed(self, event: dict):
        d = event["data"]
        await self.send_slack_update(
            text=f"🔍 *[DIAGNOSIS]*: Incident `{d['incident_id']}`. Root cause identified: *{d['root_cause']}*.",
            incident_id=d["incident_id"]
        )

    async def on_governance_verdict(self, event: dict):
        d = event["data"]
        v = d["verdict"]
        if v["decision"] == "DENY":
            await self.send_slack_update(
                text=f"❌ *[GOVERNANCE DENY]*: Proposed remediation `{v['action_name']}` block reasons: {', '.join(v['reason_codes'])}",
                incident_id=d["incident_id"]
            )
        elif v["decision"] == "CONSENT_NEEDED":
            await self.send_slack_update(
                text=f"⚠️ *[CONSENT REQUIRED]*: Proposed remediation `{v['action_name']}` requires approval from role *{v['required_approver_role']}* (Risk: {v['risk']['risk_level']}, Blast Radius: {v['blast_radius']['score']}).",
                incident_id=d["incident_id"]
            )

    async def on_remediation_approved(self, event: dict):
        d = event["data"]
        await self.send_slack_update(
            text=f"✅ *[CONSENT GRANTED]*: SRE approved action: `{d['action']['name']}`. Remediator Agent is spinning up workflow execution...",
            incident_id=d["incident_id"]
        )

    async def on_jit_credentials_accepted(self, event: dict):
        d = event["data"]
        await self.send_slack_update(
            text=f"🔑 *[JIT BROKER]*: Credentials verified and accepted for execution of `{d['action_id']}`.",
            incident_id=d["incident_id"]
        )

    async def on_orchestrator_step(self, event: dict):
        d = event["data"]
        await self.send_slack_update(
            text=f"⚙️ *[ORCHESTRATOR]*: {d['message']}",
            incident_id=d["incident_id"]
        )

    async def on_slo_verification(self, event: dict):
        d = event["data"]
        if d["passed"]:
            await self.send_slack_update(
                text=f"📈 *[VERIFIER PASS]*: SLO validated! DB capacity is now {d['value']}% (SLO < 75%). Service metrics are stable.",
                incident_id=d["incident_id"]
            )
        else:
            await self.send_slack_update(
                text=f"📉 *[VERIFIER FAIL]*: SLO validated! DB capacity is {d['value']}% (SLO limit 75%). Triggering Rollback Engine...",
                incident_id=d["incident_id"]
            )

    async def on_rollback_execution(self, event: dict):
        d = event["data"]
        await self.send_slack_update(
            text=f"🔄 *[ROLLBACK]*: {d['message']}",
            incident_id=d["incident_id"]
        )

    async def on_incident_closed(self, event: dict):
        d = event["data"]
        status_text = "remediation successful" if d["success"] else "remedied with rollback"
        await self.send_slack_update(
            text=f"🏁 *[INCIDENT CLOSED]*: Incident `{d['incident_id']}` has been closed ({status_text}). Chained audit trail finalized.",
            incident_id=d["incident_id"]
        )

# Initialize and subscribe communicator
communicator = CommunicatorAgent()
bus.subscribe("INCIDENT_DETECTED", communicator.on_incident_detected)
bus.subscribe("INCIDENT_DIAGNOSED", communicator.on_incident_diagnosed)
bus.subscribe("GOVERNANCE_VERDICT", communicator.on_governance_verdict)
bus.subscribe("REMEDIATION_APPROVED", communicator.on_remediation_approved)
bus.subscribe("JIT_CREDENTIALS_ACCEPTED", communicator.on_jit_credentials_accepted)
bus.subscribe("ORCHESTRATOR_STEP", communicator.on_orchestrator_step)
bus.subscribe("SLO_VERIFICATION", communicator.on_slo_verification)
bus.subscribe("ROLLBACK_EXECUTION", communicator.on_rollback_execution)
bus.subscribe("INCIDENT_CLOSED", communicator.on_incident_closed)

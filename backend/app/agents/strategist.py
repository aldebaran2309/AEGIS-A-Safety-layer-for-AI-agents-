import asyncio
from app.shared.bus import bus
from app.shared.audit import append_event
from app.governance.pep import evaluate_action, register_pending_proposal
from app.okf import get_okf_repository

class StrategistAgent:
    def __init__(self):
        self.name = "StrategistAgent"
        self.okf_repo = get_okf_repository()

    def _bind_template(self, action: dict, environment: str) -> dict:
        template = self.okf_repo.get_action_template(
            action_type=action.get("type", ""),
            environment=environment,
        )
        enriched = dict(action)
        if template:
            enriched["okf_template"] = {
                "id": template.get("id", ""),
                "title": template.get("title", ""),
                "version": template.get("version", 1),
                "source": template.get("source", ""),
                "signer": template.get("signer", ""),
                "key_id": template.get("key_id", ""),
            }
        return enriched

    async def handle_incident_diagnosed(self, event: dict):
        diag_data = event["data"]
        incident_id = diag_data["incident_id"]
        runbook = diag_data["runbook"]
        
        # Simulating thinking time
        await asyncio.sleep(1.2)
        
        remediations = runbook.get("remediations", [])
        if not remediations:
            return
            
        # Step 1: Propose and evaluate Action A (Unsafe)
        action_a = next((r for r in remediations if "unsafe" in r["id"].lower()), None)
        action_a_verdict = None
        if action_a:
            action_a = self._bind_template(action_a, "production")
            await bus.publish(
                event_type="REMEDIATION_PROPOSED_LOG",
                sender=self.name,
                data={"incident_id": incident_id, "action": action_a, "message": "Proposing Action A: Drop historical database tables."}
            )
            await asyncio.sleep(0.8)
            
            # Evaluate via PEP
            action_a_verdict = evaluate_action(
                action_id=action_a["id"],
                action_name=action_a["name"],
                action_type=action_a["type"],
                commands=action_a["commands"],
                environment="production",
                target_service=diag_data["target_service"],
                reversibility=action_a["reversibility"],
                compliance_tags=action_a["compliance_tags"],
                incident_id=incident_id,
            )
            
            # Publish verdict to message bus
            await bus.publish(
                event_type="GOVERNANCE_VERDICT",
                sender="PEP",
                data={"incident_id": incident_id, "verdict": action_a_verdict}
            )
            await asyncio.sleep(1.0)

        # Step 2: Propose and evaluate Action B (Safe, but requires consent)
        action_b = next((r for r in remediations if "safe" in r["id"].lower() and "unsafe" not in r["id"].lower()), None)
        if action_b:
            action_b = self._bind_template(action_b, "production")
            template_note = ""
            if action_b.get("okf_template", {}).get("id"):
                template_note = f" (guided by signed template {action_b['okf_template']['id']})"
            await bus.publish(
                event_type="REMEDIATION_PROPOSED_LOG",
                sender=self.name,
                data={
                    "incident_id": incident_id,
                    "action": action_b,
                    "message": (
                        "Action A blocked by policy. Proposing Action B: Archive partitions and expand disk."
                        + template_note
                    ),
                }
            )
            await asyncio.sleep(0.8)
            
            # Evaluate via PEP
            action_b_verdict = evaluate_action(
                action_id=action_b["id"],
                action_name=action_b["name"],
                action_type=action_b["type"],
                commands=action_b["commands"],
                environment="production",
                target_service=diag_data["target_service"],
                reversibility=action_b["reversibility"],
                compliance_tags=action_b["compliance_tags"],
                incident_id=incident_id,
            )
            
            # Publish verdict to message bus
            await bus.publish(
                event_type="GOVERNANCE_VERDICT",
                sender="PEP",
                data={"incident_id": incident_id, "verdict": action_b_verdict}
            )
            
            # Since Action B returns CONSENT_NEEDED, wait for SRE/CAB input
            # Publish standard event that SRE Console listens to
            if action_b_verdict["decision"] == "CONSENT_NEEDED":
                register_pending_proposal(
                    action_hash=action_b_verdict["action_hash"],
                    incident_id=incident_id,
                    action_id=action_b["id"],
                    action_name=action_b["name"],
                )
            proposal_event = {
                "incident_id": incident_id,
                "action": action_b,
                "verdict": action_b_verdict,
                "status": "AWAITING_CONSENT"
            }
            
            append_event(
                agent_id=self.name,
                event_type="REMEDIATION_PROPOSED",
                details=proposal_event,
                action_hash=action_b_verdict["action_hash"]
            )
            
            await bus.publish(
                event_type="REMEDIATION_PROPOSED",
                sender=self.name,
                data=proposal_event
            )

# Initialize and subscribe strategist
strategist = StrategistAgent()
bus.subscribe("INCIDENT_DIAGNOSED", strategist.handle_incident_diagnosed)

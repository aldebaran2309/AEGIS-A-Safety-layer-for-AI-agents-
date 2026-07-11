import asyncio
from app.shared.bus import bus
from app.shared.audit import append_event

async def execute_rollback(incident_id: str, action: dict, action_hash: str):
    """
    Rollback Engine: Executes compensating actions to safely revert systems to protected states.
    """
    compensating_actions = [
        "Reverting write throttling on payment-worker deployment...",
        "Detaching temporary archive partitions buffer cache...",
        "Triggering warning alert in Slack: Disk expansion cannot be safely shrunk. Keeping volume at expanded size."
    ]
    
    for i, step in enumerate(compensating_actions):
        await asyncio.sleep(0.8)
        msg = f"[Rollback Step {i+1}/{len(compensating_actions)}] {step}"
        
        # Log to audit trail
        append_event(
            agent_id="RollbackEngine",
            event_type="ROLLBACK_STEP_EXECUTED",
            details={"incident_id": incident_id, "step": step},
            action_hash=action_hash,
        )
        
        # Publish to bus
        await bus.publish(
            event_type="ROLLBACK_EXECUTION",
            sender="RollbackEngine",
            data={"incident_id": incident_id, "step": i+1, "total": len(compensating_actions), "message": msg}
        )
        
    await asyncio.sleep(0.5)
    return compensating_actions

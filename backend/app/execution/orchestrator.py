import asyncio
from app.shared.bus import bus
from app.shared.audit import append_event
from app.execution.verifier import verify_slo
from app.execution.rollback import execute_rollback

async def orchestrator_run(incident_id: str, action: dict, verdict: dict, simulate_slo_fail: bool = False):
    """
    Workflow Orchestrator (simulating Temporal/Argo workflows).
    Executes action adapters step-by-step using JIT credentials (tokens).
    """
    commands = action.get("commands", [])
    total_steps = len(commands)
    
    append_event(
        agent_id="WorkflowOrchestrator",
        event_type="WORKFLOW_STARTED",
        details={"incident_id": incident_id, "action_id": action["id"], "total_steps": total_steps},
        action_hash=verdict["action_hash"]
    )
    
    for i, cmd in enumerate(commands):
        # Simulating execution step latency
        await asyncio.sleep(1.0)
        
        msg = f"[Step {i+1}/{total_steps}] Executing action adapter: `{cmd}`"
        
        # Log step
        append_event(
            agent_id="WorkflowOrchestrator",
            event_type="WORKFLOW_STEP_EXECUTED",
            details={"incident_id": incident_id, "step": i+1, "command": cmd},
            action_hash=verdict["action_hash"]
        )
        
        # Publish step update
        await bus.publish(
            event_type="ORCHESTRATOR_STEP",
            sender="WorkflowOrchestrator",
            data={
                "incident_id": incident_id,
                "step": i+1,
                "total": total_steps,
                "command": cmd,
                "message": msg
            }
        )

    # 4. SLO Verification
    verification = await verify_slo(incident_id, action, verdict["action_hash"], simulate_slo_fail)
    
    if verification["passed"]:
        # Finalize incident with success
        append_event(
            agent_id="WorkflowOrchestrator",
            event_type="INCIDENT_CLOSED",
            details={"incident_id": incident_id, "status": "resolved", "final_db_usage": verification["value"]},
            action_hash=verdict["action_hash"]
        )
        await bus.publish(
            event_type="INCIDENT_CLOSED",
            sender="WorkflowOrchestrator",
            data={"incident_id": incident_id, "success": True, "details": verification}
        )
    else:
        # Run Rollback
        append_event(
            agent_id="WorkflowOrchestrator",
            event_type="SLO_VERIFICATION_FAILED",
            details={"incident_id": incident_id, "message": "SLO checks failed post-execution. Initializing rollback."},
            action_hash=verdict["action_hash"]
        )
        
        # Execute compensating actions
        await execute_rollback(incident_id, action, verdict["action_hash"])
        
        # Finalize incident with rollback status
        append_event(
            agent_id="WorkflowOrchestrator",
            event_type="INCIDENT_CLOSED",
            details={"incident_id": incident_id, "status": "rolled_back", "final_db_usage": verification["value"]},
            action_hash=verdict["action_hash"]
        )
        await bus.publish(
            event_type="INCIDENT_CLOSED",
            sender="WorkflowOrchestrator",
            data={"incident_id": incident_id, "success": False, "details": verification}
        )

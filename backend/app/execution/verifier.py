import asyncio
from app.shared.bus import bus
from app.shared.audit import append_event

async def verify_slo(
    incident_id: str,
    action: dict,
    action_hash: str,
    simulate_fail: bool = False,
) -> dict:
    """
    Verifier Plane: Runs SLO and health checks.
    Checks if database capacity has fallen below 75% limit and database write latency is stable.
    """
    # Simulating health checks running
    await asyncio.sleep(1.0)
    
    if simulate_fail:
        # SLO Check fails (Disk usage remains high or database errors out)
        value = 85
        passed = False
    else:
        # SLO Check passes (Disk usage drops to 72%)
        value = 72
        passed = True

    result = {
        "passed": passed,
        "value": value,
        "latency_ms": 10,
        "errors_per_second": 0.0,
        "message": f"SLO check verified DB usage at {value}% (Limit < 75%)." if passed else f"SLO check failed. DB usage at {value}% (Limit < 75%)."
    }

    # Log to audit trail
    append_event(
        agent_id="Verifier",
        event_type="SLO_VERIFICATION",
        details={"incident_id": incident_id, "action_id": action["id"], "result": result},
        action_hash=action_hash,
    )

    # Publish on bus
    await bus.publish(
        event_type="SLO_VERIFICATION",
        sender="Verifier",
        data={"incident_id": incident_id, "action_id": action["id"], "passed": passed, "value": value, "result": result}
    )

    return result

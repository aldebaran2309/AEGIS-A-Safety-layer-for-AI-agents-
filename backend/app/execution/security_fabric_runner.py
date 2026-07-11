import asyncio
import hashlib
from typing import Any, Dict, List

from app.execution.adapters import execute_with_adapter
from app.shared.audit import append_event
from app.shared.boundary_guard import evaluate_boundary
from app.shared.bus import bus
from app.shared.config import settings
from app.shared.provider_registry import infer_adapter, normalize_provider
from app.shared.tee import trusted_execution_runtime


def _command_hash(command: str) -> str:
    return hashlib.sha256((command or "").encode("utf-8")).hexdigest()


async def execute_security_intent(
    *,
    incident_id: str,
    action_id: str,
    action_hash: str,
    environment: str,
    provider: str,
    target_service: str,
    commands: List[str],
    actor: str,
    metadata: Dict[str, Any] | None = None,
) -> Dict[str, Any]:
    """
    Cloud-agnostic execution runner for the security fabric path.
    This intentionally emits command hashes (not raw commands) for safer telemetry.
    """
    provider_norm = normalize_provider(provider)
    meta = metadata or {}
    tee_gate = trusted_execution_runtime.evaluate_gate(
        environment=environment,
        metadata=meta,
    )
    if tee_gate.decision != "PERMIT":
        reason = (
            "; ".join(tee_gate.reason_codes)
            if tee_gate.reason_codes
            else "TEE_POLICY_BLOCKED: trusted execution policy blocked command dispatch."
        )
        append_event(
            agent_id="SecurityFabricRunner",
            event_type="TRUSTED_EXECUTION_BLOCKED",
            details={
                "incident_id": incident_id,
                "action_id": action_id,
                "provider": provider_norm,
                "target_service": target_service,
                "requested_by": actor,
                "reason_codes": tee_gate.reason_codes,
                "trusted_execution": tee_gate.summary,
            },
            action_hash=action_hash,
        )
        await bus.publish(
            event_type="TRUSTED_EXECUTION_BLOCKED",
            sender="SecurityFabricRunner",
            data={
                "incident_id": incident_id,
                "action_id": action_id,
                "provider": provider_norm,
                "reason": reason,
            },
        )
        return {
            "status": "blocked",
            "incident_id": incident_id,
            "action_id": action_id,
            "action_hash": action_hash,
            "provider": provider_norm,
            "target_service": target_service,
            "steps": [],
            "metadata": meta,
            "trusted_execution": tee_gate.summary,
            "reason": reason,
        }

    boundary = evaluate_boundary(provider=provider_norm, environment=environment, metadata=meta)
    meta = dict(boundary.normalized_metadata)
    if boundary.decision != "PERMIT":
        reason = (
            "; ".join(boundary.reason_codes)
            if boundary.reason_codes
            else "BOUNDARY_RECHECK_BLOCKED: execution blocked by boundary policy re-check."
        )
        append_event(
            agent_id="SecurityFabricRunner",
            event_type="SECURITY_FABRIC_EXECUTION_BLOCKED",
            details={
                "incident_id": incident_id,
                "action_id": action_id,
                "provider": provider_norm,
                "target_service": target_service,
                "requested_by": actor,
                "decision": boundary.decision,
                "reason_codes": boundary.reason_codes,
                "tenant_id": meta.get("tenant_id", ""),
            },
            action_hash=action_hash,
        )
        await bus.publish(
            event_type="SECURITY_FABRIC_EXECUTION_BLOCKED",
            sender="SecurityFabricRunner",
            data={
                "incident_id": incident_id,
                "action_id": action_id,
                "provider": provider_norm,
                "reason": reason,
            },
        )
        return {
            "status": "blocked",
            "incident_id": incident_id,
            "action_id": action_id,
            "action_hash": action_hash,
            "provider": provider_norm,
            "target_service": target_service,
            "steps": [],
            "metadata": meta,
            "reason": reason,
        }
    total_steps = len(commands or [])
    steps: List[Dict[str, Any]] = []

    append_event(
        agent_id="SecurityFabricRunner",
        event_type="SECURITY_FABRIC_EXECUTION_STARTED",
        details={
            "incident_id": incident_id,
            "action_id": action_id,
            "provider": provider_norm,
            "target_service": target_service,
            "total_steps": total_steps,
            "requested_by": actor,
            "tenant_id": meta.get("tenant_id", ""),
        },
        action_hash=action_hash,
    )

    for i, command in enumerate(commands or [], start=1):
        await asyncio.sleep(0.15)
        sealed_payload = trusted_execution_runtime.seal_execution_payload(
            {
                "incident_id": incident_id,
                "action_id": action_id,
                "provider": provider_norm,
                "target_service": target_service,
                "command": command,
            }
        )
        adapter = infer_adapter(provider_norm, command)
        adapter_result = execute_with_adapter(
            adapter_name=adapter,
            command=command,
            context={
                "incident_id": incident_id,
                "action_id": action_id,
                "provider": provider_norm,
                "target_service": target_service,
                "metadata": meta,
                "connector_mode": settings.CONNECTOR_MODE,
                "trusted_execution": tee_gate.summary,
                "sealed_payload": sealed_payload,
            },
        )
        step_status = "completed" if adapter_result.get("status") == "completed" else "blocked"
        step_result = {
            "step": i,
            "total": total_steps,
            "provider": provider_norm,
            "adapter": adapter,
            "connector_mode": adapter_result.get("mode", settings.CONNECTOR_MODE),
            "external_call": bool(adapter_result.get("external_call", False)),
            "command_hash": _command_hash(command),
            "status": step_status,
            "message": adapter_result.get("message", ""),
            "trusted_execution": {
                "enforced": bool(tee_gate.summary.get("enforced", False)),
                "provider": tee_gate.summary.get("provider", ""),
                "attestation_valid": bool(tee_gate.summary.get("attestation_valid", False)),
                "sealed_payload": bool(sealed_payload.get("sealed", False)),
                "seal_key_id": sealed_payload.get("key_id", ""),
            },
        }
        steps.append(step_result)
        append_event(
            agent_id="SecurityFabricRunner",
            event_type=(
                "SECURITY_FABRIC_STEP_EXECUTED"
                if step_status == "completed"
                else "SECURITY_FABRIC_STEP_BLOCKED"
            ),
            details={
                "incident_id": incident_id,
                "action_id": action_id,
                "adapter_result": adapter_result,
                **step_result,
            },
            action_hash=action_hash,
        )
        await bus.publish(
            event_type="SECURITY_FABRIC_STEP",
            sender="SecurityFabricRunner",
            data={
                "incident_id": incident_id,
                "action_id": action_id,
                **step_result,
            },
        )
        if step_status != "completed":
            result = {
                "status": "blocked",
                "incident_id": incident_id,
                "action_id": action_id,
                "action_hash": action_hash,
                "provider": provider_norm,
                "target_service": target_service,
                "steps": steps,
                "metadata": meta,
                "reason": adapter_result.get("message", "Adapter blocked command."),
            }
            append_event(
                agent_id="SecurityFabricRunner",
                event_type="SECURITY_FABRIC_EXECUTION_BLOCKED",
                details={
                    "incident_id": incident_id,
                    "action_id": action_id,
                    "provider": provider_norm,
                    "target_service": target_service,
                    "blocked_step": i,
                    "reason": result["reason"],
                    "requested_by": actor,
                },
                action_hash=action_hash,
            )
            await bus.publish(
                event_type="SECURITY_FABRIC_EXECUTION_BLOCKED",
                sender="SecurityFabricRunner",
                data={
                    "incident_id": incident_id,
                    "action_id": action_id,
                    "provider": provider_norm,
                    "blocked_step": i,
                    "reason": result["reason"],
                },
            )
            return result

    result = {
        "status": "executed",
        "incident_id": incident_id,
        "action_id": action_id,
        "action_hash": action_hash,
        "provider": provider_norm,
        "target_service": target_service,
        "steps": steps,
        "metadata": meta,
    }

    append_event(
        agent_id="SecurityFabricRunner",
        event_type="SECURITY_FABRIC_EXECUTION_COMPLETED",
        details={
            "incident_id": incident_id,
            "action_id": action_id,
            "provider": provider_norm,
            "target_service": target_service,
            "steps_executed": total_steps,
            "requested_by": actor,
        },
        action_hash=action_hash,
    )
    await bus.publish(
        event_type="SECURITY_FABRIC_EXECUTION_COMPLETED",
        sender="SecurityFabricRunner",
        data={
            "incident_id": incident_id,
            "action_id": action_id,
            "provider": provider_norm,
            "target_service": target_service,
            "steps_executed": total_steps,
        },
    )
    return result

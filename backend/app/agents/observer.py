import asyncio
from app.shared.bus import bus
from app.shared.audit import append_event

class ObserverAgent:
    def __init__(self):
        self.name = "ObserverAgent"

    async def detect_anomaly(self, trigger_details: dict):
        """Called when an infra metric or log alert is received."""
        incident_id = f"INC-{asyncio.get_event_loop().time():.0f}"
        
        event_data = {
            "incident_id": incident_id,
            "severity": "SEV-1",
            "source": "Prometheus/CloudWatch Alert",
            "metric": "db_capacity_pct",
            "value": trigger_details.get("value", 98),
            "description": "Production primary database disk capacity has reached critical levels (98%).",
            "timestamp": trigger_details.get("timestamp")
        }
        
        # Log to audit trail
        append_event(
            agent_id=self.name,
            event_type="INCIDENT_DETECTED",
            details=event_data
        )
        
        # Publish to message bus
        await bus.publish(
            event_type="INCIDENT_DETECTED",
            sender=self.name,
            data=event_data
        )
        return incident_id

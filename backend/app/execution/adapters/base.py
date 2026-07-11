from dataclasses import dataclass
from typing import Any, Dict, List


@dataclass
class AdapterExecutionResult:
    status: str
    connector: str
    mode: str
    external_call: bool
    message: str
    details: Dict[str, Any]

    def as_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status,
            "connector": self.connector,
            "mode": self.mode,
            "external_call": self.external_call,
            "message": self.message,
            "details": dict(self.details or {}),
        }


class SecurityAdapter:
    """
    Common connector contract for cloud/platform action execution.
    Implementations are safe-by-default and may run in stub/dry-run mode.
    """

    connector_name: str = "base_adapter"
    accepted_prefixes: List[str] = []
    strict_prefix_match: bool = False

    def execute_command(self, command: str, context: Dict[str, Any]) -> AdapterExecutionResult:
        raise NotImplementedError


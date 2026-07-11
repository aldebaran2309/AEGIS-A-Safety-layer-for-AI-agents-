import logging
import shlex
import shutil
import subprocess
import time
from typing import Any, Dict, List

from app.execution.adapters.base import AdapterExecutionResult, SecurityAdapter
from app.shared.config import settings


logger = logging.getLogger("AEGIS_ExecutionAdapters")
FORBIDDEN_LIVE_COMMAND_TOKENS = ["&&", "||", "|", ";", "`", "$(", ">", "<", "\n", "\r"]


def _preview_text(value: str, max_chars: int) -> str:
    text = (value or "").strip().replace("\r", " ").replace("\n", " | ")
    if len(text) <= max_chars:
        return text
    return text[: max(32, max_chars)] + "...[truncated]"


class StubSecurityAdapter(SecurityAdapter):
    """
    Non-destructive connector stub.
    It validates adapter routing and command shape, and returns structured results.
    """

    def __init__(
        self,
        *,
        connector_name: str,
        accepted_prefixes: List[str] | None = None,
        strict_prefix_match: bool = False,
    ) -> None:
        self.connector_name = connector_name
        self.accepted_prefixes = list(accepted_prefixes or [])
        self.strict_prefix_match = bool(strict_prefix_match)

    def _validate_prefix(self, lowered_command: str, mode: str) -> AdapterExecutionResult | None:
        if self.strict_prefix_match and self.accepted_prefixes:
            prefixes = [p.lower() for p in self.accepted_prefixes]
            if not any(lowered_command.startswith(prefix) for prefix in prefixes):
                return AdapterExecutionResult(
                    status="blocked",
                    connector=self.connector_name,
                    mode=mode,
                    external_call=False,
                    message=(
                        f"Connector blocked: command does not match expected prefixes {self.accepted_prefixes} "
                        f"for {self.connector_name}."
                    ),
                    details={
                        "reason": "CONNECTOR_PREFIX_MISMATCH",
                        "accepted_prefixes": list(self.accepted_prefixes),
                    },
                )
        return None

    def execute_command(self, command: str, context: Dict[str, Any]) -> AdapterExecutionResult:
        cmd = (command or "").strip()
        lowered = cmd.lower()
        mode = str(context.get("connector_mode", "stub")).strip().lower() or "stub"

        if mode != "stub":
            return AdapterExecutionResult(
                status="blocked",
                connector=self.connector_name,
                mode=mode,
                external_call=False,
                message=(
                    "Connector blocked: non-stub mode is not enabled in this build. "
                    "Implement provider SDK/API calls before production execution."
                ),
                details={"reason": "CONNECTOR_NON_STUB_UNAVAILABLE"},
            )

        prefix_violation = self._validate_prefix(lowered, mode)
        if prefix_violation:
            return prefix_violation

        return AdapterExecutionResult(
            status="completed",
            connector=self.connector_name,
            mode=mode,
            external_call=False,
            message=f"{self.connector_name} accepted command in stub mode.",
            details={"accepted_prefixes": list(self.accepted_prefixes)},
        )


class LiveCliSecurityAdapter(StubSecurityAdapter):
    """
    Executes provider CLI actions in connector_mode=live with strict hardening.
    Execution remains gated by governance (PEP + boundary checks) before adapter dispatch.
    """

    def __init__(
        self,
        *,
        connector_name: str,
        accepted_prefixes: List[str] | None = None,
        strict_prefix_match: bool = True,
        allowed_binaries: List[str] | None = None,
    ) -> None:
        super().__init__(
            connector_name=connector_name,
            accepted_prefixes=accepted_prefixes,
            strict_prefix_match=strict_prefix_match,
        )
        self.allowed_binaries = [b.strip().lower() for b in (allowed_binaries or []) if b and b.strip()]

    def execute_command(self, command: str, context: Dict[str, Any]) -> AdapterExecutionResult:
        cmd = (command or "").strip()
        lowered = cmd.lower()
        mode = str(context.get("connector_mode", "stub")).strip().lower() or "stub"

        # Safe fallback behavior for demonstrations and tests.
        if mode == "stub":
            prefix_violation = self._validate_prefix(lowered, mode)
            if prefix_violation:
                return prefix_violation
            return AdapterExecutionResult(
                status="completed",
                connector=self.connector_name,
                mode=mode,
                external_call=False,
                message=f"{self.connector_name} accepted command in stub mode.",
                details={"accepted_prefixes": list(self.accepted_prefixes)},
            )

        if mode != "live":
            return AdapterExecutionResult(
                status="blocked",
                connector=self.connector_name,
                mode=mode,
                external_call=False,
                message=f"Connector blocked: unsupported connector_mode '{mode}'.",
                details={"reason": "CONNECTOR_MODE_UNSUPPORTED"},
            )

        if not settings.ENABLE_LIVE_EXECUTION:
            return AdapterExecutionResult(
                status="blocked",
                connector=self.connector_name,
                mode=mode,
                external_call=False,
                message=(
                    "Connector blocked: live execution is disabled. "
                    "Set AEGIS_ENABLE_LIVE_EXECUTION=true only after cloud credentials and governance are configured."
                ),
                details={"reason": "LIVE_EXECUTION_DISABLED"},
            )

        prefix_violation = self._validate_prefix(lowered, mode)
        if prefix_violation:
            return prefix_violation

        if len(cmd) > max(256, int(settings.LIVE_COMMAND_MAX_CHARS)):
            return AdapterExecutionResult(
                status="blocked",
                connector=self.connector_name,
                mode=mode,
                external_call=False,
                message="Connector blocked: command length exceeds configured live safety limit.",
                details={"reason": "LIVE_COMMAND_TOO_LONG", "max_chars": int(settings.LIVE_COMMAND_MAX_CHARS)},
            )

        for token in FORBIDDEN_LIVE_COMMAND_TOKENS:
            if token in cmd:
                return AdapterExecutionResult(
                    status="blocked",
                    connector=self.connector_name,
                    mode=mode,
                    external_call=False,
                    message=(
                        "Connector blocked: shell control operators are not allowed in live mode. "
                        "Submit one explicit cloud command per step."
                    ),
                    details={"reason": "LIVE_COMMAND_FORBIDDEN_TOKEN", "token": token},
                )

        try:
            argv = shlex.split(cmd, posix=False)
        except Exception as exc:
            return AdapterExecutionResult(
                status="blocked",
                connector=self.connector_name,
                mode=mode,
                external_call=False,
                message=f"Connector blocked: unable to parse command safely ({type(exc).__name__}).",
                details={"reason": "LIVE_COMMAND_PARSE_ERROR"},
            )

        if not argv:
            return AdapterExecutionResult(
                status="blocked",
                connector=self.connector_name,
                mode=mode,
                external_call=False,
                message="Connector blocked: empty command.",
                details={"reason": "LIVE_COMMAND_EMPTY"},
            )

        binary = (argv[0] or "").strip()
        binary_l = binary.lower()
        if self.allowed_binaries and binary_l not in self.allowed_binaries:
            return AdapterExecutionResult(
                status="blocked",
                connector=self.connector_name,
                mode=mode,
                external_call=False,
                message=(
                    f"Connector blocked: executable '{binary}' is not in allowlist {self.allowed_binaries} "
                    f"for {self.connector_name}."
                ),
                details={"reason": "LIVE_EXECUTABLE_NOT_ALLOWED", "allowed_binaries": list(self.allowed_binaries)},
            )

        resolved = shutil.which(binary)
        if not resolved:
            return AdapterExecutionResult(
                status="blocked",
                connector=self.connector_name,
                mode=mode,
                external_call=False,
                message=(
                    f"Connector blocked: required CLI '{binary}' not found on host PATH for {self.connector_name}."
                ),
                details={"reason": "LIVE_CLI_MISSING", "binary": binary},
            )

        timeout = max(5, int(settings.LIVE_EXECUTION_TIMEOUT_SECONDS))
        start = time.monotonic()
        try:
            completed = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            duration_ms = int((time.monotonic() - start) * 1000)
            return AdapterExecutionResult(
                status="blocked",
                connector=self.connector_name,
                mode=mode,
                external_call=True,
                message=f"{self.connector_name} live command timed out after {timeout}s.",
                details={
                    "reason": "LIVE_EXECUTION_TIMEOUT",
                    "timeout_seconds": timeout,
                    "duration_ms": duration_ms,
                    "binary": binary,
                    "cli_path": resolved,
                    "stderr_preview": _preview_text(str(getattr(exc, "stderr", "") or ""), settings.LIVE_OUTPUT_MAX_CHARS),
                },
            )
        except Exception as exc:
            logger.exception("Live command execution failed unexpectedly for %s", self.connector_name)
            return AdapterExecutionResult(
                status="blocked",
                connector=self.connector_name,
                mode=mode,
                external_call=True,
                message=f"{self.connector_name} live command failed to start ({type(exc).__name__}).",
                details={"reason": "LIVE_EXECUTION_ERROR", "binary": binary},
            )

        duration_ms = int((time.monotonic() - start) * 1000)
        stdout_preview = _preview_text(completed.stdout or "", settings.LIVE_OUTPUT_MAX_CHARS)
        stderr_preview = _preview_text(completed.stderr or "", settings.LIVE_OUTPUT_MAX_CHARS)
        details = {
            "binary": binary,
            "cli_path": resolved,
            "return_code": int(completed.returncode),
            "duration_ms": duration_ms,
            "stdout_preview": stdout_preview,
            "stderr_preview": stderr_preview,
        }
        if completed.returncode != 0:
            details["reason"] = "LIVE_COMMAND_EXIT_NONZERO"
            return AdapterExecutionResult(
                status="blocked",
                connector=self.connector_name,
                mode=mode,
                external_call=True,
                message=f"{self.connector_name} live command returned non-zero exit code {completed.returncode}.",
                details=details,
            )

        return AdapterExecutionResult(
            status="completed",
            connector=self.connector_name,
            mode=mode,
            external_call=True,
            message=f"{self.connector_name} executed live command successfully.",
            details=details,
        )


_ADAPTERS: Dict[str, SecurityAdapter] = {
    "aws_api_adapter": LiveCliSecurityAdapter(
        connector_name="aws_api_adapter",
        accepted_prefixes=["aws "],
        strict_prefix_match=True,
        allowed_binaries=settings.AWS_LIVE_BINARIES,
    ),
    "azure_api_adapter": LiveCliSecurityAdapter(
        connector_name="azure_api_adapter",
        accepted_prefixes=["az "],
        strict_prefix_match=True,
        allowed_binaries=settings.AZURE_LIVE_BINARIES,
    ),
    "gcp_api_adapter": LiveCliSecurityAdapter(
        connector_name="gcp_api_adapter",
        accepted_prefixes=["gcloud "],
        strict_prefix_match=True,
        allowed_binaries=settings.GCP_LIVE_BINARIES,
    ),
    "salesforce_api_adapter": LiveCliSecurityAdapter(
        connector_name="salesforce_api_adapter",
        accepted_prefixes=["sf ", "sfdx "],
        strict_prefix_match=True,
        allowed_binaries=settings.SALESFORCE_LIVE_BINARIES,
    ),
    "kubernetes_adapter": StubSecurityAdapter(
        connector_name="kubernetes_adapter",
        accepted_prefixes=["kubectl "],
        strict_prefix_match=True,
    ),
    "terraform_adapter": StubSecurityAdapter(
        connector_name="terraform_adapter",
        accepted_prefixes=["terraform "],
        strict_prefix_match=True,
    ),
    "ansible_adapter": StubSecurityAdapter(
        connector_name="ansible_adapter",
        accepted_prefixes=["ansible ", "ansible-playbook "],
        strict_prefix_match=True,
    ),
    "shell_adapter": StubSecurityAdapter(
        connector_name="shell_adapter",
        accepted_prefixes=[],
        strict_prefix_match=False,
    ),
    "generic_adapter": StubSecurityAdapter(
        connector_name="generic_adapter",
        accepted_prefixes=[],
        strict_prefix_match=False,
    ),
}


def execute_with_adapter(
    *,
    adapter_name: str,
    command: str,
    context: Dict[str, Any] | None = None,
) -> Dict[str, Any]:
    adapter = _ADAPTERS.get(adapter_name, _ADAPTERS["generic_adapter"])
    result = adapter.execute_command(command, context or {})
    return result.as_dict()


def available_adapters() -> List[str]:
    return sorted(_ADAPTERS.keys())

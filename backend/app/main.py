import asyncio
import base64
import binascii
import json
import logging
import os
import re
import secrets
import subprocess
import sys
import time
import io
from typing import Any, Dict, List

from fastapi import Depends, FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

import app.agents.communicator
import app.agents.diagnostician as diagnostician_module
import app.agents.remediator
import app.agents.strategist
from app.agents.observer import ObserverAgent
from app.execution.security_fabric_runner import execute_security_intent
from app.execution.adapters import available_adapters
from app.okf import get_okf_repository
from app.governance.pep import (
    POLICY_VERSION,
    consume_pending_proposal,
    evaluate_action,
    generate_action_hash,
    get_pending_proposal,
    is_jit_token_replayed,
    mark_jit_token_used,
    record_consent,
    register_pending_proposal,
    verify_jit_token,
)
from app.security.auth import (
    Principal,
    create_access_token,
    get_current_principal,
    principal_from_token_value,
    require_role,
)
from app.security.explain import security_overview
from app.tee_session import confidential_sandbox
from app.tenancy import PLAN_ENTITLEMENTS, tenant_registry
from app.shared.audit import AUDIT_LOG_PATH, seal_chain, verify_against_anchors, verify_audit_trail
from app.shared.bus import bus
from app.shared.config import settings
from app.shared.crypto import audit_field_crypto
from app.shared.attestation_chain import verify_attestation_chain
from app.shared.attestation_bundle import local_bundle_paths
from app.shared.provider_registry import provider_aliases, supported_providers
from app.shared.state_store import state_store
from app.shared.tee import trusted_execution_runtime

try:
    from pypdf import PdfReader
except Exception:  # pragma: no cover - optional dependency in some local setups
    PdfReader = None

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("AEGIS_Main")

app = FastAPI(title="AEGIS Security Fabric API", version="1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.ALLOWED_ORIGINS,
    # In development, accept any localhost / 127.0.0.1 port so a Vite dev server
    # that lands on 5174/4173/etc. (because 5173 was taken) never breaks CORS.
    # Production keeps the strict explicit allowlist (regex disabled).
    allow_origin_regex=(None if settings.IS_PRODUCTION else r"http://(localhost|127\.0\.0\.1)(:\d+)?"),
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS", "PUT", "DELETE"],
    # X-API-Key is required: the frontend sends it for static-key auth, and a
    # preflight requesting a header not listed here is rejected with 400.
    allow_headers=["Authorization", "Content-Type", "X-API-Key", "X-Requested-With"],
)


@app.middleware("http")
async def security_headers(request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    return response


# One-time WebSocket tickets (short-lived, minted from bearer auth).
WS_TICKETS: Dict[str, Dict[str, Any]] = {}
SENSITIVE_KEYS = {
    "token",
    "token_preview",
    "signature",
    "authorization",
    "password",
    "secret",
    "api_key",
    "client_secret",
    "cookie",
}
DATA_PLANE_FILES = {
    "cmdb": "cmdb.json",
    "runbooks": "runbooks.json",
    "history": "history.json",
    "documents": "documents.json",
}
OKF_ALLOWED_STAGES = {"draft", "reviewed", "active"}
OKF_FILE_RE = re.compile(r"^[A-Za-z0-9._-]+\.md$")
PDF_INGESTION_MAX_BYTES = 12 * 1024 * 1024
PDF_INGESTION_MAX_TEXT_CHARS = 120000


def _is_local_client(host: str) -> bool:
    return host in {"127.0.0.1", "::1", "localhost", "testclient"}


def _cleanup_ws_tickets() -> None:
    now = time.time()
    expired = [ticket for ticket, data in WS_TICKETS.items() if data.get("exp", 0) <= now]
    for ticket in expired:
        WS_TICKETS.pop(ticket, None)


def _data_plane_path(dataset: str) -> str:
    file_name = DATA_PLANE_FILES.get((dataset or "").strip().lower(), "")
    if not file_name:
        raise ValueError("Unsupported dataset. Use one of: cmdb, runbooks, history, documents.")
    return os.path.join(os.path.dirname(__file__), "data_plane", file_name)


def _write_json_atomic(path: str, data: Dict[str, Any]) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    temp_path = f"{path}.tmp.{secrets.token_hex(8)}"
    try:
        with open(temp_path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
            f.write("\n")
        os.replace(temp_path, path)
    finally:
        if os.path.exists(temp_path):
            os.remove(temp_path)


def _read_json_or_default(path: str, default: Dict[str, Any]) -> Dict[str, Any]:
    if not os.path.exists(path):
        return dict(default)
    try:
        with open(path, "r", encoding="utf-8") as f:
            parsed = json.load(f)
        if isinstance(parsed, dict):
            return parsed
    except Exception:
        pass
    return dict(default)


def _require_non_empty_string(value: Any, field_name: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string.")


def _validate_cmdb_document(document: Dict[str, Any]) -> None:
    services = document.get("services")
    if not isinstance(services, dict) or not services:
        raise ValueError("CMDB payload must contain a non-empty 'services' object.")
    for service_id, service in services.items():
        _require_non_empty_string(service_id, "services.<id>")
        if not isinstance(service, dict):
            raise ValueError(f"services.{service_id} must be an object.")
        for field in ("name", "type", "environment", "criticality", "status"):
            _require_non_empty_string(service.get(field), f"services.{service_id}.{field}")
        dependencies = service.get("dependencies", [])
        if not isinstance(dependencies, list):
            raise ValueError(f"services.{service_id}.dependencies must be a list.")
        for index, dep in enumerate(dependencies):
            _require_non_empty_string(dep, f"services.{service_id}.dependencies[{index}]")


def _validate_runbooks_document(document: Dict[str, Any]) -> None:
    runbooks = document.get("runbooks")
    if not isinstance(runbooks, dict) or not runbooks:
        raise ValueError("Runbooks payload must contain a non-empty 'runbooks' object.")
    for alert_key, runbook in runbooks.items():
        _require_non_empty_string(alert_key, "runbooks.<alert_key>")
        if not isinstance(runbook, dict):
            raise ValueError(f"runbooks.{alert_key} must be an object.")
        for field in ("alert_name", "target_service", "description"):
            _require_non_empty_string(runbook.get(field), f"runbooks.{alert_key}.{field}")

        diagnostics = runbook.get("diagnostic_steps", [])
        if not isinstance(diagnostics, list):
            raise ValueError(f"runbooks.{alert_key}.diagnostic_steps must be a list.")
        for index, step in enumerate(diagnostics):
            _require_non_empty_string(step, f"runbooks.{alert_key}.diagnostic_steps[{index}]")

        remediations = runbook.get("remediations", [])
        if not isinstance(remediations, list) or not remediations:
            raise ValueError(f"runbooks.{alert_key}.remediations must be a non-empty list.")
        for rem_index, action in enumerate(remediations):
            if not isinstance(action, dict):
                raise ValueError(f"runbooks.{alert_key}.remediations[{rem_index}] must be an object.")
            for field in ("id", "name", "description", "type", "risk", "reversibility"):
                _require_non_empty_string(
                    action.get(field),
                    f"runbooks.{alert_key}.remediations[{rem_index}].{field}",
                )
            commands = action.get("commands", [])
            if not isinstance(commands, list) or not commands:
                raise ValueError(
                    f"runbooks.{alert_key}.remediations[{rem_index}].commands must be a non-empty list."
                )
            for cmd_index, command in enumerate(commands):
                _require_non_empty_string(
                    command,
                    f"runbooks.{alert_key}.remediations[{rem_index}].commands[{cmd_index}]",
                )
            tags = action.get("compliance_tags", [])
            if not isinstance(tags, list):
                raise ValueError(
                    f"runbooks.{alert_key}.remediations[{rem_index}].compliance_tags must be a list."
                )
            for tag_index, tag in enumerate(tags):
                _require_non_empty_string(
                    tag,
                    f"runbooks.{alert_key}.remediations[{rem_index}].compliance_tags[{tag_index}]",
                )


def _validate_history_document(document: Dict[str, Any]) -> None:
    incidents = document.get("past_incidents")
    if not isinstance(incidents, list):
        raise ValueError("History payload must contain 'past_incidents' as a list.")
    for index, incident in enumerate(incidents):
        if not isinstance(incident, dict):
            raise ValueError(f"past_incidents[{index}] must be an object.")
        for field in (
            "incident_id",
            "timestamp",
            "alert",
            "root_cause",
            "remediation_taken",
            "outcome",
        ):
            _require_non_empty_string(incident.get(field), f"past_incidents[{index}].{field}")
        duration = incident.get("duration_minutes")
        if not isinstance(duration, int) or duration < 0:
            raise ValueError(f"past_incidents[{index}].duration_minutes must be a non-negative integer.")


def _validate_documents_document(document: Dict[str, Any]) -> None:
    records = document.get("documents")
    if not isinstance(records, list):
        raise ValueError("Documents payload must contain 'documents' as a list.")

    for index, record in enumerate(records):
        if not isinstance(record, dict):
            raise ValueError(f"documents[{index}] must be an object.")
        for field in ("doc_id", "title", "source", "text"):
            _require_non_empty_string(record.get(field), f"documents[{index}].{field}")
        tags = record.get("tags", [])
        if tags is None:
            tags = []
        if not isinstance(tags, list):
            raise ValueError(f"documents[{index}].tags must be a list.")
        for tag_index, tag in enumerate(tags):
            _require_non_empty_string(tag, f"documents[{index}].tags[{tag_index}]")
        metadata = record.get("metadata", {})
        if metadata is None:
            metadata = {}
        if not isinstance(metadata, dict):
            raise ValueError(f"documents[{index}].metadata must be an object.")


def _validate_data_plane_document(dataset: str, document: Dict[str, Any]) -> None:
    if dataset == "cmdb":
        _validate_cmdb_document(document)
        return
    if dataset == "runbooks":
        _validate_runbooks_document(document)
        return
    if dataset == "history":
        _validate_history_document(document)
        return
    if dataset == "documents":
        _validate_documents_document(document)
        return
    raise ValueError("Unsupported dataset. Use one of: cmdb, runbooks, history, documents.")


def _slugify(value: str) -> str:
    base = re.sub(r"[^a-zA-Z0-9]+", "-", (value or "").strip().lower()).strip("-")
    return base or "document"


def _extract_pdf_text(pdf_bytes: bytes) -> Dict[str, Any]:
    if PdfReader is None:
        raise RuntimeError(
            "PDF parsing dependency is missing. Install backend requirements "
            "(pypdf) and restart the backend."
        )

    reader = PdfReader(io.BytesIO(pdf_bytes))
    page_count = len(reader.pages)
    page_text_chunks: List[str] = []
    for page in reader.pages:
        extracted = page.extract_text() or ""
        normalized = extracted.strip()
        if normalized:
            page_text_chunks.append(normalized)

    full_text = "\n\n".join(page_text_chunks).strip()
    if not full_text:
        raise RuntimeError(
            "The uploaded PDF has no extractable text. If this is a scanned image PDF, "
            "run OCR first and upload the OCR text PDF."
        )

    if len(full_text) > PDF_INGESTION_MAX_TEXT_CHARS:
        full_text = full_text[:PDF_INGESTION_MAX_TEXT_CHARS]

    return {"text": full_text, "page_count": page_count}


def _normalize_okf_stage(stage: str) -> str:
    normalized = (stage or "").strip().lower()
    if normalized == "concepts":
        normalized = "active"
    if normalized not in OKF_ALLOWED_STAGES:
        raise ValueError("OKF stage must be one of: draft, reviewed, active.")
    return normalized


def _sanitize_okf_filename(file_name: str) -> str:
    normalized = os.path.basename((file_name or "").strip())
    if not OKF_FILE_RE.fullmatch(normalized):
        raise ValueError("file_name must be a simple .md filename (letters, numbers, dot, dash, underscore).")
    return normalized


def _redact_sensitive(data: Any) -> Any:
    if isinstance(data, dict):
        clean = {}
        for k, v in data.items():
            lower = str(k).lower()
            if lower in SENSITIVE_KEYS:
                clean[k] = "[REDACTED]"
            elif lower == "commands":
                clean[k] = "[REDACTED_COMMANDS]"
            else:
                clean[k] = _redact_sensitive(v)
        return clean
    if isinstance(data, list):
        return [_redact_sensitive(v) for v in data]
    return data


def _sanitize_event_for_role(event: dict, role: str) -> dict:
    payload = {
        "type": "BUS_EVENT",
        "event_type": event["event_type"],
        "sender": event["sender"],
        "data": _redact_sensitive(event["data"]),
        "timestamp": event["timestamp"],
    }
    # Non-CAB connections receive only high-level diagnosis metadata.
    if role != "CAB_or_SRE_Lead" and payload["event_type"] == "INCIDENT_DIAGNOSED":
        safe_data = dict(payload["data"])
        rag = safe_data.get("rag", {})
        if isinstance(rag, dict):
            safe_data["rag"] = {
                "enabled": rag.get("enabled", False),
                "provider": rag.get("provider", "unknown"),
                "confidence": rag.get("confidence", 0.0),
                "evidence_doc_ids": rag.get("evidence_doc_ids", []),
            }
        payload["data"] = safe_data
    return payload


class ConnectionManager:
    def __init__(self):
        self.active_connections: List[Dict[str, Any]] = []

    async def connect(self, websocket: WebSocket, principal: Principal):
        await websocket.accept()
        self.active_connections.append({"socket": websocket, "principal": principal})
        logger.info("WebSocket client connected for subject=%s role=%s", principal.sub, principal.role)

    def disconnect(self, websocket: WebSocket):
        self.active_connections = [c for c in self.active_connections if c["socket"] != websocket]
        logger.info("WebSocket client disconnected")

    async def broadcast(self, event: dict):
        stale: List[WebSocket] = []
        for conn in self.active_connections:
            socket = conn["socket"]
            principal = conn["principal"]
            try:
                await socket.send_json(_sanitize_event_for_role(event, principal.role))
            except Exception:
                stale.append(socket)
        for socket in stale:
            self.disconnect(socket)


manager = ConnectionManager()


def forward_event_to_websocket(event: dict):
    asyncio.create_task(manager.broadcast(event))


bus.register_global_listener(forward_event_to_websocket)


class TriggerIncidentPayload(BaseModel):
    value: float = 98.0


class RecordConsentPayload(BaseModel):
    incident_id: str
    action_hash: str
    approved: bool
    action_id: str
    simulate_slo_fail: bool = False


class DevLoginPayload(BaseModel):
    username: str
    tenant_id: str = settings.DEFAULT_TENANT_ID


class CreateTenantPayload(BaseModel):
    tenant_id: str
    name: str = ""
    plan: str = "free"


class MintApiKeyPayload(BaseModel):
    # tenant_id is taken from the URL path; this optional field is ignored.
    tenant_id: str = ""
    role: str = "service"
    sub: str = ""


class OkfPromotePayload(BaseModel):
    relative_path: str


class OkfPublishPayload(BaseModel):
    relative_path: str


class SecurityActionIntentPayload(BaseModel):
    incident_id: str
    action_id: str
    action_name: str
    action_type: str
    commands: List[str] = Field(default_factory=list)
    environment: str = "production"
    target_service: str
    reversibility: str
    compliance_tags: List[str] = Field(default_factory=list)
    provider: str = "generic"
    tenant_id: str = settings.DEFAULT_TENANT_ID
    org_id: str = ""
    region: str = ""
    data_classification: str = "internal"
    destination_org: str = ""
    destination_region: str = ""
    aws_account_id: str = ""
    aws_role_arn: str = ""
    azure_tenant_id: str = ""
    azure_subscription_id: str = ""
    gcp_org_id: str = ""
    gcp_project_id: str = ""
    salesforce_org_id: str = ""
    metadata: Dict[str, Any] = Field(default_factory=dict)


class SecurityIntentConsentPayload(BaseModel):
    action_hash: str
    approved: bool
    intent: SecurityActionIntentPayload
    auto_execute: bool = False


class SecurityIntentExecutePayload(BaseModel):
    action_hash: str
    token: str
    intent: SecurityActionIntentPayload


class TeeBaselineAcknowledgePayload(BaseModel):
    provider: str
    measurement: str
    attestation_sha256: str = ""
    signer: str = ""


class TeeBootstrapLocalPayload(BaseModel):
    regenerate_bundle: bool = True
    require_gpu: bool = True
    strict_provider_evidence: bool = True
    require_software_gate: bool = True
    disable_nonce_one_time: bool = True


class DataPlaneIngestionPayload(BaseModel):
    dataset: str
    document: Dict[str, Any]
    reindex: bool = True


class OkfIngestionPayload(BaseModel):
    file_name: str
    markdown: str
    stage: str = "draft"
    replace_existing: bool = True
    reindex: bool = True


class PdfIngestionPayload(BaseModel):
    file_name: str
    file_content_b64: str
    title: str = ""
    tags: List[str] = Field(default_factory=list)
    reindex: bool = True


class ConfidentialComputePayload(BaseModel):
    # mode: prompt | search | compute | open
    mode: str = "prompt"
    prompt: str
    environment: str = "production"
    # open mode only: local | confidential | openai | gemini (blank = server default)
    provider: str = ""
    # open + cloud only: extra values (names, account numbers) to vault explicitly.
    sensitive_terms: List[str] = Field(default_factory=list)
    # one-time approval token for consent-gated sandbox prompts
    approval_id: str = ""


class SandboxApprovalPayload(BaseModel):
    approval_id: str
    approved: bool


def _auto_load_local_attestation() -> None:
    """
    Dev convenience: (re)generate the host-bound CPU/GPU attestation bundle and
    hot-load it, so the attestation chain shows VALID after every restart or
    code change. (The software layer hashes the LIVE app binary — any code edit
    invalidates yesterday's reference, which is exactly the drift the chain is
    meant to catch; in dev we re-baseline automatically instead of showing
    BROKEN.) Production never auto-attests.
    """
    if settings.IS_PRODUCTION or not settings.TEE_AUTO_LOCAL_ATTESTATION:
        return
    try:
        paths = local_bundle_paths()
        _run_local_attestation_generation(paths["bundle_dir"])
        required = [paths["cpu"], paths["gpu_primary"], paths["reference"]]
        if any(not os.path.isfile(p) for p in required):
            logger.warning("Auto local attestation: bundle incomplete after generation; skipping.")
            return
        settings.TEE_ATTESTATION_DOC = paths["cpu"]
        settings.TEE_REFERENCE_MEASUREMENTS = paths["reference"]
        settings.TEE_GPU_ATTESTATION_DOC = paths["gpu_primary"]
        settings.TEE_GPU_ATTESTATION_DOCS = [paths["gpu_primary"]]
        settings.TEE_GPU_VERIFICATION_MODE = "any"
        # Dashboard polling re-verifies constantly; a one-time nonce would flag
        # replay on every refresh when static local docs are reused.
        settings.TEE_NONCE_ONE_TIME = False
        trusted_execution_runtime._refresh_runtime_state(force=True)
        chain = verify_attestation_chain()
        logger.info(
            "Local attestation bundle auto-loaded (dev): attestation chain overall_valid=%s",
            chain.get("overall_valid"),
        )
    except Exception as exc:
        logger.warning("Auto local attestation skipped: %s", exc)


@app.on_event("startup")
def startup_event():
    chain_ok = verify_audit_trail()
    anchors_ok = verify_against_anchors()
    if not chain_ok or not anchors_ok:
        logger.error(
            "AUDIT INTEGRITY CHECK FAILED on startup (chain_ok=%s, anchors_ok=%s). "
            "The audit log may have been tampered with.",
            chain_ok,
            anchors_ok,
        )
        if settings.FAIL_CLOSED_ON_AUDIT_TAMPER:
            raise RuntimeError("Fail-closed startup: audit integrity check failed.")
    else:
        logger.info("Audit trail integrity verified on startup.")

    crypto_status = audit_field_crypto.status()
    if (
        settings.AUDIT_FIELD_ENCRYPTION_ENABLED
        and settings.AUDIT_FIELD_ENCRYPTION_REQUIRE_KEY
        and not crypto_status.get("ready", False)
    ):
        raise RuntimeError(
            "Fail-closed startup: audit field encryption required but not ready "
            f"({crypto_status.get('error', 'unknown error')})."
        )
    logger.info(
        "Audit field encryption status: enabled=%s ready=%s key_id=%s",
        crypto_status.get("enabled"),
        crypto_status.get("ready"),
        crypto_status.get("key_id"),
    )
    trusted_execution_runtime.startup_assertions()
    tee_health = trusted_execution_runtime.health()
    logger.info(
        "Trusted execution status: enforced=%s provider=%s attestation_valid=%s seal_ready=%s",
        tee_health.get("enforced"),
        tee_health.get("provider"),
        tee_health.get("attestation_valid"),
        tee_health.get("seal_ready"),
    )

    if settings.AUDIT_ANCHOR_ENABLED:
        seal_chain()

    # Keep the attestation chain VALID across restarts/code changes (dev only).
    _auto_load_local_attestation()


@app.get("/api/health")
def health_check():
    return {
        "status": "healthy",
        "time": time.time(),
        "policy_version": POLICY_VERSION,
        "trusted_execution": {
            "enforced": settings.TEE_ENFORCED,
            "provider": settings.TEE_PROVIDER,
            "attestation_required": settings.TEE_ATTESTATION_REQUIRED,
            "attestation_valid": trusted_execution_runtime.health().get("attestation_valid", False),
        },
    }


@app.post("/auth/dev-login")
def dev_login(payload: DevLoginPayload, request: Request):
    """
    Dev-only local identity seam. Disabled in prod by default.
    """
    if not settings.ENABLE_DEV_LOGIN:
        raise HTTPException(status_code=404, detail="Not found")
    client_host = request.client.host if request.client else ""
    if not _is_local_client(client_host):
        raise HTTPException(status_code=403, detail="Dev login allowed only from localhost")
    role = settings.DEV_USERS.get(payload.username)
    if not role:
        raise HTTPException(status_code=401, detail="Unknown user")
    tenant = tenant_registry.get_tenant(payload.tenant_id)
    if not tenant:
        raise HTTPException(status_code=404, detail=f"Unknown tenant '{payload.tenant_id}'")
    token = create_access_token(
        sub=payload.username, role=role, tenant_id=tenant.tenant_id, plan=tenant.plan
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "role": role,
        "tenant_id": tenant.tenant_id,
        "plan": tenant.plan,
    }


@app.post("/auth/ws-ticket")
def mint_ws_ticket(principal: Principal = Depends(get_current_principal)):
    _cleanup_ws_tickets()
    ticket = secrets.token_urlsafe(24)
    WS_TICKETS[ticket] = {
        "sub": principal.sub,
        "role": principal.role,
        "tenant_id": principal.tenant_id,
        "plan": principal.plan,
        "exp": time.time() + settings.WS_TICKET_TTL,
    }
    return {"ticket": ticket, "expires_in": settings.WS_TICKET_TTL}


@app.get("/api/cmdb")
def get_cmdb(principal: Principal = Depends(require_role("service", "CAB_or_SRE_Lead"))):
    cmdb_path = os.path.join(os.path.dirname(__file__), "data_plane", "cmdb.json")
    with open(cmdb_path, "r", encoding="utf-8") as f:
        return json.load(f)


@app.get("/api/runbooks")
def get_runbooks(principal: Principal = Depends(require_role("service", "CAB_or_SRE_Lead"))):
    runbook_path = os.path.join(os.path.dirname(__file__), "data_plane", "runbooks.json")
    with open(runbook_path, "r", encoding="utf-8") as f:
        return json.load(f)


@app.get("/api/history")
def get_history(principal: Principal = Depends(require_role("service", "CAB_or_SRE_Lead"))):
    history_path = os.path.join(os.path.dirname(__file__), "data_plane", "history.json")
    with open(history_path, "r", encoding="utf-8") as f:
        return json.load(f)


@app.get("/api/ingestion/status")
def ingestion_status(principal: Principal = Depends(require_role("CAB_or_SRE_Lead"))):
    file_status: Dict[str, Any] = {}
    for dataset in DATA_PLANE_FILES:
        path = _data_plane_path(dataset)
        file_status[dataset] = {
            "path": os.path.relpath(path, os.path.dirname(__file__)).replace("\\", "/"),
            "exists": os.path.exists(path),
            "size_bytes": os.path.getsize(path) if os.path.exists(path) else 0,
            "updated_at_epoch": os.path.getmtime(path) if os.path.exists(path) else 0,
        }
    okf_repo = get_okf_repository()
    return {
        "status": "ok",
        "data_plane": file_status,
        "okf_dir": okf_repo.okf_dir,
    }


@app.post("/api/ingestion/data-plane")
def ingest_data_plane(
    payload: DataPlaneIngestionPayload,
    principal: Principal = Depends(require_role("CAB_or_SRE_Lead")),
):
    dataset = (payload.dataset or "").strip().lower()
    if dataset not in DATA_PLANE_FILES:
        raise HTTPException(status_code=400, detail="Unsupported dataset. Use one of: cmdb, runbooks, history, documents.")
    if not isinstance(payload.document, dict):
        raise HTTPException(status_code=400, detail="document must be a JSON object.")
    try:
        _validate_data_plane_document(dataset, payload.document)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    path = _data_plane_path(dataset)
    _write_json_atomic(path, payload.document)

    reindex_result = None
    reindex_error = ""
    if payload.reindex:
        try:
            reindex_result = diagnostician_module.diagnostician.reindex_knowledge_base()
        except Exception as exc:
            reindex_error = str(exc)

    return {
        "status": "ok",
        "dataset": dataset,
        "path": os.path.relpath(path, os.path.dirname(__file__)).replace("\\", "/"),
        "updated_by": principal.sub,
        "reindexed": bool(payload.reindex),
        "reindex_result": reindex_result,
        "reindex_error": reindex_error,
    }


@app.post("/api/ingestion/pdf")
def ingest_pdf_document(
    payload: PdfIngestionPayload,
    principal: Principal = Depends(require_role("CAB_or_SRE_Lead")),
):
    file_name = os.path.basename((payload.file_name or "").strip())
    if not file_name.lower().endswith(".pdf"):
        raise HTTPException(status_code=400, detail="Only .pdf files are supported.")

    try:
        pdf_bytes = base64.b64decode(payload.file_content_b64.encode("utf-8"), validate=True)
    except (ValueError, binascii.Error):
        raise HTTPException(status_code=400, detail="Invalid base64 payload for PDF content.")

    if not pdf_bytes:
        raise HTTPException(status_code=400, detail="Uploaded PDF payload is empty.")
    if len(pdf_bytes) > PDF_INGESTION_MAX_BYTES:
        raise HTTPException(
            status_code=400,
            detail=f"PDF exceeds max upload size ({PDF_INGESTION_MAX_BYTES // (1024 * 1024)} MB).",
        )

    try:
        extracted = _extract_pdf_text(pdf_bytes)
    except RuntimeError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Unable to parse PDF: {exc}")

    parsed_tags = []
    for tag in payload.tags or []:
        if isinstance(tag, str):
            cleaned = tag.strip()
            if cleaned:
                parsed_tags.append(cleaned)
    title = (payload.title or "").strip() or os.path.splitext(file_name)[0]

    now = int(time.time())
    doc_id = f"uploaded_pdf::{_slugify(title)}::{now}"
    record = {
        "doc_id": doc_id,
        "title": title,
        "source": f"upload/{file_name}",
        "text": extracted["text"],
        "tags": parsed_tags,
        "metadata": {
            "kind": "uploaded_pdf",
            "uploaded_by": principal.sub,
            "tenant_id": principal.tenant_id,
            "uploaded_at_epoch": now,
            "original_file_name": file_name,
            "page_count": extracted["page_count"],
        },
    }

    path = _data_plane_path("documents")
    store = _read_json_or_default(path, {"documents": []})
    documents = store.get("documents")
    if not isinstance(documents, list):
        documents = []
    documents.append(record)
    store["documents"] = documents
    _write_json_atomic(path, store)

    reindex_result = None
    reindex_error = ""
    if payload.reindex:
        try:
            reindex_result = diagnostician_module.diagnostician.reindex_knowledge_base()
        except Exception as exc:
            reindex_error = str(exc)

    return {
        "status": "ok",
        "doc_id": doc_id,
        "title": title,
        "source": record["source"],
        "page_count": extracted["page_count"],
        "text_chars": len(extracted["text"]),
        "path": os.path.relpath(path, os.path.dirname(__file__)).replace("\\", "/"),
        "updated_by": principal.sub,
        "reindexed": bool(payload.reindex),
        "reindex_result": reindex_result,
        "reindex_error": reindex_error,
    }


@app.post("/api/ingestion/okf")
def ingest_okf_document(
    payload: OkfIngestionPayload,
    principal: Principal = Depends(require_role("CAB_or_SRE_Lead")),
):
    stage = _normalize_okf_stage(payload.stage)
    file_name = _sanitize_okf_filename(payload.file_name)
    markdown = (payload.markdown or "").strip()
    if not markdown:
        raise HTTPException(status_code=400, detail="markdown content cannot be empty.")

    okf_repo = get_okf_repository()
    stage_dir = os.path.join(okf_repo.okf_dir, stage)
    os.makedirs(stage_dir, exist_ok=True)

    target_path = os.path.abspath(os.path.join(stage_dir, file_name))
    okf_root = os.path.abspath(okf_repo.okf_dir)
    if not target_path.startswith(okf_root + os.sep):
        raise HTTPException(status_code=400, detail="Invalid target path.")
    if os.path.exists(target_path) and not payload.replace_existing:
        raise HTTPException(status_code=409, detail="File already exists. Set replace_existing=true to overwrite.")

    previous_content = None
    if os.path.exists(target_path):
        with open(target_path, "r", encoding="utf-8") as f:
            previous_content = f.read()

    with open(target_path, "w", encoding="utf-8") as f:
        f.write(markdown + "\n")

    rel_path = os.path.relpath(target_path, okf_root).replace("\\", "/")
    validation = okf_repo.validate_bundle()
    file_errors = [
        err
        for err in validation.get("errors", [])
        if err.startswith(f"{rel_path} (")
    ]

    if file_errors:
        if previous_content is None:
            os.remove(target_path)
        else:
            with open(target_path, "w", encoding="utf-8") as f:
                f.write(previous_content)
        raise HTTPException(
            status_code=400,
            detail={
                "message": "Uploaded OKF document failed validation.",
                "errors": file_errors,
            },
        )

    reindex_result = None
    reindex_error = ""
    if payload.reindex:
        try:
            reindex_result = diagnostician_module.diagnostician.reindex_knowledge_base()
        except Exception as exc:
            reindex_error = str(exc)

    return {
        "status": "ok",
        "path": rel_path,
        "stage": stage,
        "updated_by": principal.sub,
        "validation_ok": bool(validation.get("ok", False)),
        "reindexed": bool(payload.reindex),
        "reindex_result": reindex_result,
        "reindex_error": reindex_error,
    }


@app.get("/api/audit/trail")
def get_audit_trail(principal: Principal = Depends(require_role("CAB_or_SRE_Lead"))):
    if not os.path.exists(AUDIT_LOG_PATH):
        return []
    trail = []
    with open(AUDIT_LOG_PATH, "r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                trail.append(json.loads(line.strip()))
    return trail


@app.get("/api/audit/verify")
def verify_audit(principal: Principal = Depends(require_role("CAB_or_SRE_Lead"))):
    return {
        "chain_valid": verify_audit_trail(),
        "anchors_valid": verify_against_anchors(),
    }


@app.post("/api/audit/seal")
def seal_audit(principal: Principal = Depends(require_role("CAB_or_SRE_Lead"))):
    anchor = seal_chain()
    return {"sealed": anchor is not None, "anchor": anchor}


@app.post("/api/rag/reindex")
def reindex_rag(principal: Principal = Depends(require_role("CAB_or_SRE_Lead"))):
    result = diagnostician_module.diagnostician.reindex_knowledge_base()
    return {"status": "ok", **result}


@app.get("/api/okf/validate")
def validate_okf_bundle(principal: Principal = Depends(require_role("CAB_or_SRE_Lead"))):
    result = diagnostician_module.diagnostician.validate_okf_bundle()
    return {"status": "ok", **result}


@app.post("/api/okf/bootstrap")
def bootstrap_okf_bundle(principal: Principal = Depends(require_role("CAB_or_SRE_Lead"))):
    result = diagnostician_module.diagnostician.bootstrap_okf_bundle()
    return {"status": "ok", **result}

@app.get("/api/okf/cold-start/status")
def okf_cold_start_status(principal: Principal = Depends(require_role("CAB_or_SRE_Lead"))):
    result = diagnostician_module.diagnostician.cold_start_okf_status()
    return {"status": "ok", **result}


@app.get("/api/okf/policy/context")
def okf_policy_context(
    environment: str = "production",
    principal: Principal = Depends(require_role("CAB_or_SRE_Lead")),
):
    result = diagnostician_module.diagnostician.get_okf_policy_context(environment=environment)
    return {"status": "ok", **result}


@app.post("/api/okf/workflow/promote")
def okf_promote_draft(
    payload: OkfPromotePayload,
    principal: Principal = Depends(require_role("CAB_or_SRE_Lead")),
):
    try:
        result = diagnostician_module.diagnostician.promote_okf_draft(
            relative_path=payload.relative_path,
            reviewer=principal.sub,
        )
        return {"status": "ok", **result}
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/okf/workflow/publish")
def okf_publish_reviewed(
    payload: OkfPublishPayload,
    principal: Principal = Depends(require_role("CAB_or_SRE_Lead")),
):
    try:
        result = diagnostician_module.diagnostician.publish_okf_reviewed(
            relative_path=payload.relative_path,
            publisher=principal.sub,
        )
        return {"status": "ok", **result}
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/okf/sign-active")
def okf_sign_active(
    principal: Principal = Depends(require_role("CAB_or_SRE_Lead")),
):
    try:
        result = diagnostician_module.diagnostician.sign_okf_active_documents(signer=principal.sub)
        return {"status": "ok", **result}
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/api/security-agent/providers")
@app.get("/api/security/providers")
def security_agent_supported_providers(
    principal: Principal = Depends(require_role("service", "CAB_or_SRE_Lead")),
):
    mode_note = (
        "Live connector execution is enabled. Approved actions will invoke cloud CLI/API calls."
        if settings.CONNECTOR_MODE == "live" and settings.ENABLE_LIVE_EXECUTION
        else "Current build is running in stub mode for non-destructive execution validation."
    )
    return {
        "status": "ok",
        "providers": supported_providers(),
        "adapters": available_adapters(),
        "connector_mode": settings.CONNECTOR_MODE,
        "live_execution_enabled": settings.ENABLE_LIVE_EXECUTION,
        "live_timeout_seconds": settings.LIVE_EXECUTION_TIMEOUT_SECONDS,
        "trusted_execution_enforced": settings.TEE_ENFORCED,
        "aliases": provider_aliases(),
        "notes": [
            "Unknown provider names are normalized to 'generic'.",
            "Execution remains policy/OKF-governed; provider does not bypass governance.",
            mode_note,
            "Production evaluation enforces tenant/org/region boundary and cloud identity allowlists.",
            "TEE mode can fail closed if attestation or confidential sealing controls are not ready.",
        ],
    }


@app.get("/api/security-agent/boundary/policy")
@app.get("/api/security/boundary/policy")
def security_boundary_policy(
    principal: Principal = Depends(require_role("CAB_or_SRE_Lead")),
):
    tee_health = trusted_execution_runtime.health()
    return {
        "status": "ok",
        "enforce_data_boundary": settings.ENFORCE_DATA_BOUNDARY,
        "enforce_non_prod": settings.ENFORCE_DATA_BOUNDARY_NON_PROD,
        "connector_mode": settings.CONNECTOR_MODE,
        "live_execution_enabled": settings.ENABLE_LIVE_EXECUTION,
        "live_execution_timeout_seconds": settings.LIVE_EXECUTION_TIMEOUT_SECONDS,
        "default_tenant_id": settings.DEFAULT_TENANT_ID,
        "default_org_id": settings.DEFAULT_ORG_ID,
        "default_region": settings.DEFAULT_REGION,
        "restricted_data_classes": settings.RESTRICTED_DATA_CLASSES,
        "cross_region_restricted_mode": settings.CROSS_REGION_RESTRICTED_MODE,
        "block_generic_provider_in_production": settings.BLOCK_GENERIC_PROVIDER_IN_PRODUCTION,
        "approved_connector_providers": settings.APPROVED_CONNECTOR_PROVIDERS,
        "allowlists": {
            "destination_orgs": settings.ALLOWED_DESTINATION_ORGS,
            "destination_regions": settings.ALLOWED_DESTINATION_REGIONS,
            "aws_account_ids": settings.AWS_ALLOWED_ACCOUNT_IDS,
            "aws_role_arns": settings.AWS_ALLOWED_ROLE_ARNS,
            "azure_tenant_ids": settings.AZURE_ALLOWED_TENANT_IDS,
            "azure_subscription_ids": settings.AZURE_ALLOWED_SUBSCRIPTION_IDS,
            "gcp_org_ids": settings.GCP_ALLOWED_ORG_IDS,
            "gcp_project_ids": settings.GCP_ALLOWED_PROJECT_IDS,
            "salesforce_org_ids": settings.SALESFORCE_ALLOWED_ORG_IDS,
        },
        "rag": {
            "provider": settings.RAG_PROVIDER,
            "allow_external_in_production": settings.RAG_ALLOW_EXTERNAL_IN_PRODUCTION,
        },
        "trusted_execution": {
            "enforced": settings.TEE_ENFORCED,
            "enforce_non_prod": settings.TEE_ENFORCE_NON_PROD,
            "fail_closed": settings.TEE_FAIL_CLOSED,
            "provider": settings.TEE_PROVIDER,
            "interface_id": settings.TEE_INTERFACE_ID,
            "attestation_required": settings.TEE_ATTESTATION_REQUIRED,
            "signed_attestation_required": settings.TEE_REQUIRE_SIGNED_ATTESTATION,
            "attestation_valid": tee_health.get("attestation_valid", False),
            "drift_detection_enabled": settings.TEE_DRIFT_DETECTION_ENABLED,
            "fail_on_measurement_drift": settings.TEE_FAIL_ON_MEASUREMENT_DRIFT,
            "seal_payloads": settings.TEE_SEAL_PAYLOADS,
            "seal_ready": tee_health.get("seal_ready", False),
            "key_release_provider": settings.TEE_KEY_RELEASE_PROVIDER,
            "egress_deny_by_default": settings.TEE_EGRESS_DENY_BY_DEFAULT,
            "egress_allowed_hosts": settings.TEE_EGRESS_ALLOWED_HOSTS,
            "artifact_verification_required": settings.TEE_ARTIFACT_VERIFICATION_REQUIRED,
            "hardening_profile_required": settings.TEE_HARDENING_PROFILE_REQUIRED,
        },
    }


@app.get("/api/security-agent/crypto/health")
@app.get("/api/security/crypto/health")
def security_crypto_health(
    principal: Principal = Depends(require_role("CAB_or_SRE_Lead")),
):
    return {
        "status": "ok",
        "audit_field_encryption": audit_field_crypto.status(),
        "audit_fail_closed_on_tamper": settings.FAIL_CLOSED_ON_AUDIT_TAMPER,
        "trusted_execution": trusted_execution_runtime.health(),
    }


@app.get("/api/security-agent/tee/health")
@app.get("/api/security/tee/health")
def security_tee_health(
    principal: Principal = Depends(require_role("CAB_or_SRE_Lead")),
):
    return {"status": "ok", "trusted_execution": trusted_execution_runtime.health()}


@app.get("/api/security-agent/tee/challenge")
@app.get("/api/security/tee/challenge")
def security_tee_challenge(
    principal: Principal = Depends(require_role("CAB_or_SRE_Lead")),
):
    challenge = trusted_execution_runtime.issue_nonce_challenge()
    return {"status": "ok", "challenge": challenge}


@app.get("/api/security-agent/tee/attestation/chain")
@app.get("/api/security/tee/attestation/chain")
def security_tee_attestation_chain(
    principal: Principal = Depends(require_role("service", "CAB_or_SRE_Lead")),
):
    """
    Full-system attestation chain: hardware -> measured boot chain -> software
    (app binary) -> GPU TEE, each checked against a fresh known-good reference.
    """
    return {"status": "ok", "attestation_chain": verify_attestation_chain()}


def _run_local_attestation_generation(bundle_dir: str) -> Dict[str, Any]:
    backend_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    script_path = os.path.join(backend_root, "tools", "make_attestation.py")
    if not os.path.isfile(script_path):
        raise RuntimeError(f"Attestation generator missing: {script_path}")
    cmd = [sys.executable, script_path, bundle_dir]
    result = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        stderr = (result.stderr or "").strip()
        stdout = (result.stdout or "").strip()
        details = stderr or stdout or "unknown generator failure"
        raise RuntimeError(f"Local attestation generation failed: {details}")
    return {
        "command": " ".join(cmd),
        "stdout": (result.stdout or "").strip(),
    }


@app.post("/api/security-agent/tee/attestation/bootstrap-local")
@app.post("/api/security/tee/attestation/bootstrap-local")
def security_tee_bootstrap_local(
    payload: TeeBootstrapLocalPayload,
    principal: Principal = Depends(require_role("CAB_or_SRE_Lead")),
):
    """
    Local helper for demos/dev: generate (or reuse) attestation docs from the
    host machine, hot-load them into runtime settings, and refresh TEE checks
    without a backend restart.
    """
    paths = local_bundle_paths()
    generation = {"command": "", "stdout": ""}
    if payload.regenerate_bundle:
        generation = _run_local_attestation_generation(paths["bundle_dir"])

    required = [paths["cpu"], paths["gpu_primary"], paths["reference"]]
    missing = [p for p in required if not os.path.isfile(p)]
    if missing:
        raise HTTPException(
            status_code=400,
            detail=(
                "Local attestation bundle is incomplete. Missing: "
                + ", ".join(missing)
            ),
        )

    gpu_docs = [paths["gpu_primary"]]
    reference_doc: Dict[str, Any] = {}
    try:
        with open(paths["reference"], "r", encoding="utf-8") as ref_file:
            parsed = json.load(ref_file)
            reference_doc = parsed if isinstance(parsed, dict) else {}
    except Exception:
        reference_doc = {}

    allow_measurements = {
        str(m).strip().lower()
        for m in (reference_doc.get("gpu_measurement", []) or [])
        if str(m).strip()
    }
    allow_signers = {
        str(s).strip().lower()
        for s in (reference_doc.get("gpu_signers", []) or [])
        if str(s).strip()
    }
    if os.path.isfile(paths["gpu_integrated"]):
        include_integrated = False
        try:
            with open(paths["gpu_integrated"], "r", encoding="utf-8") as gpu_file:
                gpu_doc = json.load(gpu_file)
            claims = gpu_doc.get("claims", {}) if isinstance(gpu_doc, dict) else {}
            meas = str((claims or {}).get("measurement", "")).strip().lower()
            signer = str((gpu_doc or {}).get("signer", "")).strip().lower()
            measurement_ok = (not allow_measurements) or (meas in allow_measurements)
            signer_ok = (not allow_signers) or (signer in allow_signers)
            include_integrated = bool(measurement_ok and signer_ok)
        except Exception:
            include_integrated = False
        if include_integrated:
            gpu_docs.append(paths["gpu_integrated"])

    # Hot-load local bundle into the live settings object.
    settings.TEE_ATTESTATION_DOC = paths["cpu"]
    settings.TEE_REFERENCE_MEASUREMENTS = paths["reference"]
    settings.TEE_GPU_ATTESTATION_DOC = paths["gpu_primary"]
    settings.TEE_GPU_ATTESTATION_DOCS = gpu_docs
    settings.TEE_GPU_VERIFICATION_MODE = "all" if len(gpu_docs) > 1 else "any"
    settings.TEE_REQUIRE_GPU_ATTESTATION = bool(payload.require_gpu)
    settings.TEE_PROVIDER_EVIDENCE_STRICT = bool(payload.strict_provider_evidence)
    settings.TEE_SOFTWARE_ATTESTATION_REQUIRED = bool(payload.require_software_gate)
    settings.TEE_SOFTWARE_ATTESTATION_GATE_REQUIRED = bool(payload.require_software_gate)
    if payload.disable_nonce_one_time:
        # Dashboard polling re-verifies repeatedly; one-time nonce would show
        # replay on every refresh when static docs are reused.
        settings.TEE_NONCE_ONE_TIME = False

    trusted_execution_runtime._refresh_runtime_state(force=True)
    return {
        "status": "ok",
        "message": "Local attestation bundle loaded into runtime.",
        "loaded_by": principal.sub,
        "bundle_paths": {
            "cpu": paths["cpu"],
            "gpu_docs": gpu_docs,
            "reference": paths["reference"],
        },
        "generation": generation,
        "tee_health": trusted_execution_runtime.health(),
        "attestation_chain": verify_attestation_chain(),
    }


@app.post("/api/security-agent/tee/baseline/ack")
@app.post("/api/security/tee/baseline/ack")
def security_tee_ack_baseline(
    payload: TeeBaselineAcknowledgePayload,
    principal: Principal = Depends(require_role("CAB_or_SRE_Lead")),
):
    provider = (payload.provider or "").strip().lower().replace("_", "-")
    measurement = (payload.measurement or "").strip()
    if not provider or not measurement:
        raise HTTPException(status_code=400, detail="provider and measurement are required.")
    state_store.upsert_tee_measurement_baseline(
        provider=provider,
        measurement=measurement,
        attestation_sha256=(payload.attestation_sha256 or "").strip(),
        signer=(payload.signer or principal.sub).strip(),
    )
    return {
        "status": "ok",
        "message": "TEE measurement baseline updated.",
        "provider": provider,
        "measurement": measurement,
        "updated_by": principal.sub,
    }


@app.get("/api/security-agent/security/explain")
@app.get("/api/security/security/explain")
def security_explain(
    principal: Principal = Depends(require_role("service", "CAB_or_SRE_Lead")),
):
    """Plain-English security model (the six always-on safety gates)."""
    return {"status": "ok", "overview": security_overview()}


# --- Multi-tenant control plane (SaaS + PaaS) -------------------------------

@app.get("/api/control/whoami")
def control_whoami(principal: Principal = Depends(get_current_principal)):
    """Who am I, which tenant am I scoped to, and what does my plan allow."""
    tenant = tenant_registry.get_or_default(principal.tenant_id)
    return {
        "status": "ok",
        "sub": principal.sub,
        "role": principal.role,
        "auth_method": principal.auth_method,
        "tenant": tenant.public(),
    }


@app.get("/api/control/plans")
def control_plans(principal: Principal = Depends(get_current_principal)):
    return {"status": "ok", "plans": PLAN_ENTITLEMENTS}


@app.get("/api/control/tenants")
def control_list_tenants(
    principal: Principal = Depends(require_role(settings.CONTROL_PLANE_ADMIN_ROLE)),
):
    return {"status": "ok", "tenants": tenant_registry.list_tenants()}


@app.post("/api/control/tenants")
def control_create_tenant(
    payload: CreateTenantPayload,
    principal: Principal = Depends(require_role(settings.CONTROL_PLANE_ADMIN_ROLE)),
):
    try:
        tenant = tenant_registry.create_tenant(
            tenant_id=payload.tenant_id, name=payload.name, plan=payload.plan
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return {"status": "ok", "tenant": tenant.public(), "created_by": principal.sub}


@app.get("/api/control/tenants/{tenant_id}/api-keys")
def control_list_api_keys(
    tenant_id: str,
    principal: Principal = Depends(require_role(settings.CONTROL_PLANE_ADMIN_ROLE)),
):
    if not tenant_registry.get_tenant(tenant_id):
        raise HTTPException(status_code=404, detail="tenant not found.")
    return {"status": "ok", "api_keys": tenant_registry.list_api_keys(tenant_id)}


@app.post("/api/control/tenants/{tenant_id}/api-keys")
def control_mint_api_key(
    tenant_id: str,
    payload: MintApiKeyPayload,
    principal: Principal = Depends(require_role(settings.CONTROL_PLANE_ADMIN_ROLE)),
):
    """
    Mint a PaaS API key for a tenant. The plaintext key is returned ONCE here
    and is never stored — only its SHA-256 hash is kept.
    """
    try:
        result = tenant_registry.mint_api_key(
            tenant_id=tenant_id, role=payload.role, sub=payload.sub
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return {"status": "ok", "minted_by": principal.sub, **result}


@app.post("/api/control/api-keys/{key_id}/revoke")
def control_revoke_api_key(
    key_id: str,
    principal: Principal = Depends(require_role(settings.CONTROL_PLANE_ADMIN_ROLE)),
):
    """Revoke a PaaS API key. Subsequent calls with it are rejected (401)."""
    if not tenant_registry.revoke_api_key(key_id):
        raise HTTPException(status_code=404, detail="api key not found.")
    return {"status": "ok", "revoked_key_id": key_id, "revoked_by": principal.sub}


@app.post("/api/security-agent/tee/session/compute")
@app.post("/api/security/tee/session/compute")
def tee_session_compute(
    payload: ConfidentialComputePayload,
    principal: Principal = Depends(require_role("service", "CAB_or_SRE_Lead")),
):
    """
    Run a prompt / search / computation ENTIRELY inside the trusted boundary.
    Nothing is sent to any external LLM or cloud, and prompt/output text is
    never written to logs — only content-free hashes are audited.
    """
    try:
        result = confidential_sandbox.run(
            mode=payload.mode,
            prompt=payload.prompt,
            owner=f"{principal.tenant_id}:{principal.sub}",
            environment=payload.environment,
            provider=payload.provider,
            sensitive_terms=payload.sensitive_terms,
            approval_id=payload.approval_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return {"status": result.get("status", "ok"), "tenant_id": principal.tenant_id, **result}


@app.get("/api/security-agent/tee/session/{session_id}/receipt")
@app.get("/api/security/tee/session/{session_id}/receipt")
def tee_session_receipt(
    session_id: str,
    principal: Principal = Depends(require_role("service", "CAB_or_SRE_Lead")),
):
    receipt = confidential_sandbox.get_receipt(
        session_id, owner=f"{principal.tenant_id}:{principal.sub}"
    )
    if not receipt:
        raise HTTPException(status_code=404, detail="No active session receipt (expired or not yours).")
    return {"status": "ok", "receipt": receipt}


@app.get("/api/security-agent/tee/session/history")
@app.get("/api/security/tee/session/history")
def tee_session_history(
    limit: int = 20,
    principal: Principal = Depends(require_role("service", "CAB_or_SRE_Lead")),
):
    owner = f"{principal.tenant_id}:{principal.sub}"
    return {
        "status": "ok",
        "history": confidential_sandbox.history(owner=owner, limit=limit),
        "pending_approvals": confidential_sandbox.list_pending_approvals(owner=owner),
    }


@app.post("/api/security-agent/tee/session/approval")
@app.post("/api/security/tee/session/approval")
def tee_session_approval(
    payload: SandboxApprovalPayload,
    principal: Principal = Depends(require_role("service", "CAB_or_SRE_Lead")),
):
    owner = f"{principal.tenant_id}:{principal.sub}"
    result = confidential_sandbox.review_approval(
        approval_id=payload.approval_id,
        owner=owner,
        approved=bool(payload.approved),
    )
    if result.get("status") == "not_found":
        raise HTTPException(status_code=404, detail="Approval request not found for this user.")
    if result.get("status") == "expired":
        raise HTTPException(status_code=410, detail="Approval request expired.")
    return {"status": "ok", "approval": result}


@app.get("/api/security-agent/tee/session/stats")
@app.get("/api/security/tee/session/stats")
def tee_session_stats(
    principal: Principal = Depends(require_role("service", "CAB_or_SRE_Lead")),
):
    return {"status": "ok", "sandbox": confidential_sandbox.stats()}


@app.post("/api/security-agent/tee/session/purge")
@app.post("/api/security/tee/session/purge")
def tee_session_purge(
    principal: Principal = Depends(require_role("service", "CAB_or_SRE_Lead")),
):
    dropped = confidential_sandbox.purge(owner=f"{principal.tenant_id}:{principal.sub}")
    return {"status": "ok", "purged_sessions": dropped}


@app.get("/api/security-agent/tee/open/status")
@app.get("/api/security/tee/open/status")
def tee_open_status(
    principal: Principal = Depends(require_role("service", "CAB_or_SRE_Lead")),
):
    """
    Open-mode capability status for the UI. Reports which providers can answer
    ANY question, and whether cloud egress is enabled. Never returns keys.
    Cloud usage means the prompt leaves the boundary to that provider.
    """
    return {"status": "ok", **confidential_sandbox.open_mode_capability()}


def _canonical_action_from_intent(intent: SecurityActionIntentPayload) -> Dict[str, Any]:
    return {
        "id": intent.action_id,
        "name": intent.action_name,
        "type": intent.action_type,
        "commands": list(intent.commands or []),
        "reversibility": intent.reversibility,
        "compliance_tags": list(intent.compliance_tags or []),
        "provider": intent.provider,
    }


def _sanitize_verdict(verdict: Dict[str, Any], include_token: bool) -> Dict[str, Any]:
    safe = dict(verdict or {})
    if not include_token:
        safe["token"] = None
    return safe


def _intent_metadata(
    intent: SecurityActionIntentPayload,
    principal: "Principal" = None,
) -> Dict[str, Any]:
    merged = dict(intent.metadata or {})
    # Tenant is authoritative from the verified caller when present, so a tenant
    # can never act as another tenant by putting a different tenant_id in the body.
    if principal is not None:
        merged["tenant_id"] = principal.tenant_id
    else:
        merged.setdefault("tenant_id", intent.tenant_id or settings.DEFAULT_TENANT_ID)
    field_map = {
        "org_id": intent.org_id,
        "region": intent.region,
        "data_classification": intent.data_classification,
        "destination_org": intent.destination_org,
        "destination_region": intent.destination_region,
        "aws_account_id": intent.aws_account_id,
        "aws_role_arn": intent.aws_role_arn,
        "azure_tenant_id": intent.azure_tenant_id,
        "azure_subscription_id": intent.azure_subscription_id,
        "gcp_org_id": intent.gcp_org_id,
        "gcp_project_id": intent.gcp_project_id,
        "salesforce_org_id": intent.salesforce_org_id,
    }
    for key, value in field_map.items():
        if value:
            merged[key] = value
    return merged


async def _execute_security_intent_checked(
    *,
    intent: SecurityActionIntentPayload,
    action_hash: str,
    token: str,
    principal: Principal,
) -> Dict[str, Any]:
    intent_metadata = _intent_metadata(intent, principal)
    tenant_id = str(intent_metadata.get("tenant_id") or settings.DEFAULT_TENANT_ID)
    if is_jit_token_replayed(token or ""):
        raise HTTPException(status_code=409, detail="Execution blocked: JIT token replay detected.")
    if not verify_jit_token(
        token or "",
        action_hash=action_hash,
        incident_id=intent.incident_id,
        action_id=intent.action_id,
        tenant_id=tenant_id,
    ):
        raise HTTPException(status_code=401, detail="Execution blocked: invalid or expired JIT token.")
    if not mark_jit_token_used(
        token=token or "",
        action_hash=action_hash,
        incident_id=intent.incident_id,
        action_id=intent.action_id,
        tenant_id=tenant_id,
    ):
        raise HTTPException(status_code=409, detail="Execution blocked: JIT token already consumed.")

    return await execute_security_intent(
        incident_id=intent.incident_id,
        action_id=intent.action_id,
        action_hash=action_hash,
        environment=intent.environment,
        provider=intent.provider,
        target_service=intent.target_service,
        commands=intent.commands,
        actor=principal.sub,
        metadata=intent_metadata,
    )


@app.post("/api/security-agent/intents/evaluate")
@app.post("/api/security/intents/evaluate")
async def evaluate_security_intent(
    payload: SecurityActionIntentPayload,
    principal: Principal = Depends(require_role("service", "CAB_or_SRE_Lead")),
):
    if not payload.commands:
        raise HTTPException(status_code=400, detail="commands must contain at least one action step.")
    intent_metadata = _intent_metadata(payload, principal)
    tenant_id = str(intent_metadata.get("tenant_id") or settings.DEFAULT_TENANT_ID)

    verdict = evaluate_action(
        action_id=payload.action_id,
        action_name=payload.action_name,
        action_type=payload.action_type,
        commands=payload.commands,
        environment=payload.environment,
        target_service=payload.target_service,
        reversibility=payload.reversibility,
        compliance_tags=payload.compliance_tags,
        incident_id=payload.incident_id,
        provider=payload.provider,
        metadata=intent_metadata,
    )

    if verdict.get("decision") == "CONSENT_NEEDED":
        register_pending_proposal(
            action_hash=verdict.get("action_hash", ""),
            incident_id=payload.incident_id,
            action_id=payload.action_id,
            action_name=payload.action_name,
            tenant_id=tenant_id,
        )

    return {
        "status": "ok",
        "mode": "security_agent",
        "requested_by": principal.sub,
        "decision": verdict.get("decision"),
        "verdict": _sanitize_verdict(verdict, include_token=True),
    }


@app.post("/api/security-agent/intents/consent")
@app.post("/api/security/intents/consent")
async def consent_security_intent(
    payload: SecurityIntentConsentPayload,
    principal: Principal = Depends(require_role("CAB_or_SRE_Lead")),
):
    intent = payload.intent
    intent_metadata = _intent_metadata(intent, principal)
    tenant_id = str(intent_metadata.get("tenant_id") or settings.DEFAULT_TENANT_ID)
    canonical_hash = generate_action_hash(intent.action_id, intent.commands)
    if canonical_hash != payload.action_hash:
        raise HTTPException(status_code=400, detail="action_hash mismatch for supplied intent payload.")

    pending = get_pending_proposal(
        action_hash=payload.action_hash,
        incident_id=intent.incident_id,
        action_id=intent.action_id,
        tenant_id=tenant_id,
    )
    if not pending:
        raise HTTPException(
            status_code=409,
            detail="No pending proposal found for this incident/action/hash (expired, consumed, or never proposed).",
        )

    consent_info = record_consent(
        action_hash=payload.action_hash,
        approver=principal.sub,
        approved=payload.approved,
        incident_id=intent.incident_id,
        action_id=intent.action_id,
        tenant_id=tenant_id,
    )

    if not payload.approved:
        consume_pending_proposal(
            payload.action_hash,
            incident_id=intent.incident_id,
            action_id=intent.action_id,
            tenant_id=tenant_id,
        )
        return {"status": "rejected", "mode": "security_agent", "consent": consent_info}

    verdict = evaluate_action(
        action_id=intent.action_id,
        action_name=intent.action_name,
        action_type=intent.action_type,
        commands=intent.commands,
        environment=intent.environment,
        target_service=intent.target_service,
        reversibility=intent.reversibility,
        compliance_tags=intent.compliance_tags,
        incident_id=intent.incident_id,
        provider=intent.provider,
        metadata=intent_metadata,
    )
    if verdict.get("decision") != "PERMIT" or not verdict.get("token"):
        raise HTTPException(
            status_code=409,
            detail=f"Consent recorded, but policy verdict is '{verdict.get('decision')}' so execution is blocked.",
        )

    consume_pending_proposal(
        payload.action_hash,
        incident_id=intent.incident_id,
        action_id=intent.action_id,
        tenant_id=tenant_id,
    )

    if not payload.auto_execute:
        return {
            "status": "approved",
            "mode": "security_agent",
            "consent": consent_info,
            "verdict": _sanitize_verdict(verdict, include_token=True),
        }

    execution = await _execute_security_intent_checked(
        intent=intent,
        action_hash=payload.action_hash,
        token=verdict.get("token", ""),
        principal=principal,
    )
    return {
        "status": "approved_and_executed",
        "mode": "security_agent",
        "consent": consent_info,
        "verdict": _sanitize_verdict(verdict, include_token=False),
        "execution": execution,
    }


@app.post("/api/security-agent/intents/execute")
@app.post("/api/security/intents/execute")
async def execute_security_intent_endpoint(
    payload: SecurityIntentExecutePayload,
    principal: Principal = Depends(require_role("service", "CAB_or_SRE_Lead")),
):
    intent = payload.intent
    canonical_hash = generate_action_hash(intent.action_id, intent.commands)
    if canonical_hash != payload.action_hash:
        raise HTTPException(status_code=400, detail="action_hash mismatch for supplied intent payload.")

    execution = await _execute_security_intent_checked(
        intent=intent,
        action_hash=payload.action_hash,
        token=payload.token,
        principal=principal,
    )
    return {"status": "executed", "mode": "security_agent", "execution": execution}


@app.post("/api/incident/trigger")
async def trigger_incident(
    payload: TriggerIncidentPayload,
    principal: Principal = Depends(require_role("service", "CAB_or_SRE_Lead")),
):
    observer = ObserverAgent()
    incident_id = await observer.detect_anomaly(
        {"value": payload.value, "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    )
    return {"incident_id": incident_id, "status": "triggered", "triggered_by": principal.sub}


@app.post("/governance/record-consent")
async def record_human_consent(
    payload: RecordConsentPayload,
    principal: Principal = Depends(require_role("CAB_or_SRE_Lead")),
):
    runbook_path = os.path.join(os.path.dirname(__file__), "data_plane", "runbooks.json")
    with open(runbook_path, "r", encoding="utf-8") as f:
        runbooks = json.load(f)

    action_data = None
    target_service = None
    compliance_tags: List[str] = []

    for _, rb_details in runbooks.get("runbooks", {}).items():
        for action in rb_details.get("remediations", []):
            if action["id"] == payload.action_id:
                action_data = action
                target_service = rb_details.get("target_service")
                compliance_tags = action.get("compliance_tags", [])
                break
        if action_data:
            break

    if not action_data:
        raise HTTPException(status_code=404, detail="Remediation action details not found.")

    computed_hash = generate_action_hash(action_data["id"], action_data["commands"])
    if payload.action_hash != computed_hash:
        raise HTTPException(
            status_code=400,
            detail="Action hash mismatch. Consent request does not match canonical remediation action.",
        )

    pending = get_pending_proposal(
        payload.action_hash,
        incident_id=payload.incident_id,
        action_id=payload.action_id,
    )
    if not pending:
        raise HTTPException(
            status_code=409,
            detail="No pending consent proposal found for this incident/action/hash (expired, consumed, or never proposed).",
        )

    consent_info = record_consent(
        action_hash=payload.action_hash,
        approver=principal.sub,
        approved=payload.approved,
        incident_id=payload.incident_id,
        action_id=payload.action_id,
    )

    if not payload.approved:
        consume_pending_proposal(
            payload.action_hash,
            incident_id=payload.incident_id,
            action_id=payload.action_id,
        )
        await bus.publish(
            event_type="REMEDIATION_REJECTED",
            sender="ConsentGateway",
            data={
                "status": "rejected",
                "incident_id": payload.incident_id,
                "action_id": payload.action_id,
            },
        )
        return {"status": "rejected", "consent": consent_info}

    verdict = evaluate_action(
        action_id=action_data["id"],
        action_name=action_data["name"],
        action_type=action_data["type"],
        commands=action_data["commands"],
        environment="production",
        target_service=target_service,
        reversibility=action_data["reversibility"],
        compliance_tags=compliance_tags,
        incident_id=payload.incident_id,
    )

    if verdict["decision"] != "PERMIT" or not verdict["token"]:
        raise HTTPException(
            status_code=409,
            detail=f"Consent recorded, but policy verdict is '{verdict['decision']}' so execution was not started.",
        )

    consume_pending_proposal(
        payload.action_hash,
        incident_id=payload.incident_id,
        action_id=payload.action_id,
    )

    remediation_event = {
        "incident_id": payload.incident_id,
        "action": action_data,
        "verdict": verdict,
        "simulate_slo_fail": payload.simulate_slo_fail,
    }
    await bus.publish(event_type="REMEDIATION_APPROVED", sender="ConsentGateway", data=remediation_event)

    safe_verdict = dict(verdict)
    safe_verdict["token"] = None
    return {"status": "approved_and_triggered", "verdict": safe_verdict, "consent": consent_info}


@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    _cleanup_ws_tickets()
    ticket = websocket.query_params.get("ticket", "")
    ticket_data = WS_TICKETS.pop(ticket, None)
    principal: Principal = None

    if ticket_data and ticket_data.get("exp", 0) > time.time():
        principal = Principal(
            sub=ticket_data["sub"],
            role=ticket_data["role"],
            tenant_id=ticket_data.get("tenant_id", settings.DEFAULT_TENANT_ID),
            plan=ticket_data.get("plan", settings.DEFAULT_PLAN),
        )
    elif not settings.IS_PRODUCTION:
        # Backward compatibility for local dev while frontend migrates to tickets.
        legacy_token = websocket.query_params.get("token", "")
        principal = principal_from_token_value(legacy_token)
        if principal:
            logger.warning("Using deprecated websocket token query auth path in development.")

    if principal is None:
        await websocket.close(code=1008)
        logger.warning("Rejected websocket: invalid or expired ticket.")
        return

    await manager.connect(websocket, principal)
    try:
        while True:
            data = await websocket.receive_text()
            await websocket.send_text(f"ACK: {data}")
    except WebSocketDisconnect:
        manager.disconnect(websocket)
    except Exception as exc:
        logger.error("WebSocket error: %s", exc)
        manager.disconnect(websocket)

import datetime
import hashlib
import hmac
import json
import logging
import os
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from pydantic import BaseModel, ValidationError, validator


logger = logging.getLogger("AEGIS_OKF")

RESERVED_BUNDLE_FILES = {"index.md", "log.md"}
VALID_TRUST_LEVELS = {"trusted_internal", "reviewed", "untrusted"}
VALID_STAGES = {"draft", "reviewed", "active", "archived"}


class OkfFrontmatterModel(BaseModel):
    type: str
    id: str
    title: str
    owner: str
    trust_level: str
    source: str
    updated_at: str

    # Governance/signing workflow fields
    status: Optional[str] = None
    version: Optional[int] = 1
    signer: Optional[str] = None
    key_id: Optional[str] = None
    doc_signature: Optional[str] = None

    # Optional typed fields used by specific concept types
    environment: Optional[str] = ""
    alert_key: Optional[str] = ""
    target_service: Optional[str] = ""
    action_type: Optional[str] = ""
    reversibility: Optional[str] = ""
    service_id: Optional[str] = ""
    criticality: Optional[str] = ""

    class Config:
        extra = "allow"

    @validator("trust_level")
    def validate_trust_level(cls, value: str) -> str:
        norm = (value or "").strip()
        if norm not in VALID_TRUST_LEVELS:
            raise ValueError(
                f"trust_level must be one of {sorted(VALID_TRUST_LEVELS)}, got '{value}'"
            )
        return norm

    @validator("status")
    def validate_status(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return value
        norm = value.strip().lower()
        if norm not in VALID_STAGES:
            raise ValueError(f"status must be one of {sorted(VALID_STAGES)}, got '{value}'")
        return norm

    @validator("version")
    def validate_version(cls, value: Optional[int]) -> Optional[int]:
        if value is None:
            return value
        if int(value) < 1:
            raise ValueError("version must be >= 1")
        return int(value)

    @validator("updated_at")
    def validate_updated_at(cls, value: str) -> str:
        ts = (value or "").strip()
        if not ts:
            raise ValueError("updated_at is required")
        try:
            datetime.datetime.fromisoformat(ts.replace("Z", "+00:00"))
        except Exception as exc:
            raise ValueError(f"updated_at must be ISO-8601, got '{value}'") from exc
        return ts


@dataclass
class OkfDocument:
    path: str
    rel_path: str
    stage: str
    frontmatter: Dict[str, Any]
    body: str
    reserved: bool
    schema_valid: bool
    signature_valid: bool
    signature_error: str
    trusted_for_active: bool
    eligible_for_active_index: bool

    @property
    def doc_id(self) -> str:
        return str(self.frontmatter.get("id", "")).strip() or f"okf::{self.rel_path.replace('/', '::')}"

    @property
    def updated_at(self) -> str:
        return str(self.frontmatter.get("updated_at", "")).strip()


class OkfKnowledgeRepository:
    """
    Shared OKF governance/knowledge repository.

    Responsibilities:
    - Strict frontmatter validation for concept docs
    - Signature verification for reviewed/active docs
    - Trust-level + workflow-stage enforcement for active index
    - Policy/action template extraction for governance plane
    """

    def __init__(
        self,
        *,
        okf_dir: str,
        signing_keys: Dict[str, str],
        default_key_id: str,
        default_signer: str,
        active_trust_levels: List[str],
        require_signatures: bool,
        auto_sign_dev: bool,
    ) -> None:
        self.okf_dir = os.path.abspath(okf_dir)
        self.signing_keys = dict(signing_keys or {})
        self.default_key_id = default_key_id
        self.default_signer = default_signer
        self.active_trust_levels = set(active_trust_levels or ["trusted_internal", "reviewed"])
        self.require_signatures = bool(require_signatures)
        self.auto_sign_dev = bool(auto_sign_dev)

    # ---------- Public API ----------

    def validate_bundle(self) -> Dict[str, Any]:
        docs, errors, warnings = self._load_documents()
        stage_counts: Dict[str, int] = {stage: 0 for stage in VALID_STAGES}
        for doc in docs:
            stage_counts[doc.stage] = stage_counts.get(doc.stage, 0) + 1

        # Active-index readiness: active docs must be strict-valid.
        active_errors = [e for e in errors if e.get("stage") == "active"]
        return {
            "okf_dir": self.okf_dir,
            "exists": os.path.isdir(self.okf_dir),
            "files_checked": len(docs),
            "stage_counts": stage_counts,
            "errors": [self._format_error(e) for e in errors],
            "warnings": [self._format_error(w) for w in warnings],
            "ok": len(active_errors) == 0,
            "active_index_ready": len(active_errors) == 0,
        }

    def build_active_index(self, strict: bool = True) -> List[OkfDocument]:
        self._auto_sign_if_needed()
        docs, errors, _warnings = self._load_documents()
        active_errors = [e for e in errors if e.get("stage") == "active"]
        if strict and active_errors:
            raise RuntimeError(
                "OKF active index blocked by validation/signature errors: "
                + "; ".join(self._format_error(e) for e in active_errors[:3])
            )

        active_docs = [d for d in docs if d.eligible_for_active_index]
        return self._dedupe_by_latest(active_docs)

    def get_policy_context(self, environment: str) -> Dict[str, Any]:
        env = (environment or "").strip().lower()
        try:
            docs = self.build_active_index(strict=True)
        except Exception as exc:
            return {
                "ready": False,
                "errors": [f"OKF index unavailable: {exc}"],
                "policy_documents": [],
            }

        policy_docs = [
            d
            for d in docs
            if d.frontmatter.get("type") in {"policy_constraint", "approval_matrix"}
            and self._environment_matches(d.frontmatter.get("environment", ""), env)
        ]
        constraints = self._latest_doc([d for d in policy_docs if d.frontmatter.get("type") == "policy_constraint"])
        matrix = self._latest_doc([d for d in policy_docs if d.frontmatter.get("type") == "approval_matrix"])
        if not constraints or not matrix:
            return {
                "ready": False,
                "errors": ["Missing trusted/signed policy_constraint or approval_matrix for environment."],
                "policy_documents": [d.doc_id for d in policy_docs],
            }

        deny_terms = self._normalize_lower_list(
            constraints.frontmatter.get("deny_compliance_terms", ["violation", "non_compliant"])
        ) or ["violation", "non_compliant"]
        consent_risks = self._normalize_lower_list(
            matrix.frontmatter.get("consent_required_risks", ["medium", "high", "critical"])
        ) or ["medium", "high", "critical"]

        return {
            "ready": True,
            "environment": env,
            "deny_irreversible_in_prod": bool(
                constraints.frontmatter.get("deny_irreversible_in_production", True)
            ),
            "deny_compliance_terms": deny_terms,
            "require_incident_scope": bool(
                constraints.frontmatter.get("require_incident_scope", True)
            ),
            "allowed_trust_levels_for_decision": self._normalize_list(
                constraints.frontmatter.get(
                    "allowed_trust_levels_for_decision",
                    sorted(self.active_trust_levels),
                )
            ),
            "consent_required_risks": consent_risks,
            "blast_radius_consent_threshold": self._to_int(
                matrix.frontmatter.get("blast_radius_consent_threshold", 50), 50
            ),
            "required_approver_role": str(
                matrix.frontmatter.get("required_approver_role", "CAB_or_SRE_Lead")
            ).strip()
            or "CAB_or_SRE_Lead",
            "token_ttl_seconds": self._to_int(matrix.frontmatter.get("token_ttl_seconds", 300), 300),
            "require_action_template": bool(matrix.frontmatter.get("require_action_template", True)),
            # Optional sandbox-governance fields (drive the Confidential Sandbox
            # OKF policy gate). Absent by default so existing signed policy is
            # unchanged; add + re-sign to tighten sandbox behavior.
            "sandbox_deny_terms": self._normalize_lower_list(
                constraints.frontmatter.get("sandbox_deny_terms", [])
            ),
            "sandbox_consent_terms": self._normalize_lower_list(
                constraints.frontmatter.get("sandbox_consent_terms", [])
            ),
            "sandbox_external_restricted": str(
                constraints.frontmatter.get("sandbox_external_restricted", "allow")
            ).strip().lower() or "allow",
            "policy_documents": [
                {
                    "id": constraints.doc_id,
                    "trust_level": constraints.frontmatter.get("trust_level", ""),
                    "signer": constraints.frontmatter.get("signer", ""),
                    "key_id": constraints.frontmatter.get("key_id", ""),
                },
                {
                    "id": matrix.doc_id,
                    "trust_level": matrix.frontmatter.get("trust_level", ""),
                    "signer": matrix.frontmatter.get("signer", ""),
                    "key_id": matrix.frontmatter.get("key_id", ""),
                },
            ],
        }

    def get_action_template(self, action_type: str, environment: str) -> Optional[Dict[str, Any]]:
        action_type_norm = (action_type or "").strip().lower()
        env = (environment or "").strip().lower()
        if not action_type_norm:
            return None
        try:
            docs = self.build_active_index(strict=True)
        except Exception:
            return None

        matches = []
        for doc in docs:
            fm = doc.frontmatter
            if fm.get("type") != "action_template":
                continue
            if str(fm.get("action_type", "")).strip().lower() != action_type_norm:
                continue
            if not self._environment_matches(fm.get("environment", ""), env):
                continue
            matches.append(doc)
        chosen = self._latest_doc(matches)
        if not chosen:
            return None

        return {
            "id": chosen.doc_id,
            "title": chosen.frontmatter.get("title", ""),
            "action_type": chosen.frontmatter.get("action_type", ""),
            "reversibility": chosen.frontmatter.get("reversibility", ""),
            "risk_default": chosen.frontmatter.get("risk_default", ""),
            "source": chosen.rel_path,
            "signer": chosen.frontmatter.get("signer", ""),
            "key_id": chosen.frontmatter.get("key_id", ""),
            "version": chosen.frontmatter.get("version", 1),
            "body": chosen.body,
        }

    def promote_draft_to_reviewed(self, relative_path: str, reviewer: str) -> Dict[str, Any]:
        return self._transition_document(relative_path, expected_stage="draft", next_stage="reviewed", actor=reviewer)

    def publish_reviewed_to_active(self, relative_path: str, publisher: str) -> Dict[str, Any]:
        return self._transition_document(relative_path, expected_stage="reviewed", next_stage="active", actor=publisher)

    def sign_active_documents(self, signer: Optional[str] = None) -> Dict[str, Any]:
        docs, _errors, _warnings = self._load_documents()
        signed_paths: List[str] = []
        for doc in docs:
            if doc.reserved or doc.stage != "active":
                continue
            frontmatter = dict(doc.frontmatter)
            if signer:
                frontmatter["signer"] = signer
            if not frontmatter.get("status"):
                frontmatter["status"] = "active"
            frontmatter = self._sign_frontmatter(frontmatter, doc.body)
            serialized = self._serialize_markdown(frontmatter, doc.body)
            self._write_text_file(doc.path, serialized)
            signed_paths.append(doc.rel_path)
        return {
            "status": "ok",
            "signed_count": len(signed_paths),
            "signed_paths": signed_paths,
        }

    # ---------- Workflow transitions ----------

    def _transition_document(
        self, relative_path: str, *, expected_stage: str, next_stage: str, actor: str
    ) -> Dict[str, Any]:
        src_path = os.path.abspath(os.path.join(self.okf_dir, relative_path))
        if not src_path.startswith(self.okf_dir):
            raise ValueError("Invalid path outside OKF directory.")
        if not os.path.exists(src_path):
            raise FileNotFoundError(f"Document not found: {relative_path}")

        rel = os.path.relpath(src_path, self.okf_dir).replace("\\", "/")
        raw = self._read_text_file(src_path)
        if raw is None:
            raise RuntimeError("Unable to read document.")
        frontmatter, body, parse_error = self._parse_frontmatter_and_body(raw)
        if parse_error:
            raise RuntimeError(f"Invalid markdown frontmatter: {parse_error}")

        current_stage = self._derive_stage(rel, frontmatter)
        if current_stage != expected_stage:
            raise RuntimeError(
                f"Document stage mismatch. Expected '{expected_stage}', found '{current_stage}'."
            )

        now = datetime.datetime.utcnow().isoformat() + "Z"
        next_frontmatter = dict(frontmatter)
        next_frontmatter["status"] = next_stage
        next_frontmatter["updated_at"] = now
        next_frontmatter["version"] = self._to_int(next_frontmatter.get("version", 1), 1) + 1
        if next_stage == "reviewed":
            next_frontmatter["reviewed_by"] = actor
        if next_stage == "active":
            next_frontmatter["published_by"] = actor
        next_frontmatter = self._sign_frontmatter(next_frontmatter, body)

        file_name = os.path.basename(src_path)
        target_dir = os.path.join(self.okf_dir, next_stage)
        os.makedirs(target_dir, exist_ok=True)
        target_path = os.path.join(target_dir, file_name)
        serialized = self._serialize_markdown(next_frontmatter, body)
        self._write_text_file(target_path, serialized)
        if os.path.abspath(target_path) != os.path.abspath(src_path):
            os.remove(src_path)

        return {
            "status": "ok",
            "from_stage": current_stage,
            "to_stage": next_stage,
            "path": os.path.relpath(target_path, self.okf_dir).replace("\\", "/"),
            "doc_id": next_frontmatter.get("id", ""),
            "version": next_frontmatter.get("version", 1),
        }

    # ---------- Internal validation / loading ----------

    def _auto_sign_if_needed(self) -> None:
        if not self.auto_sign_dev:
            return
        docs, _errors, _warnings = self._load_documents()
        for doc in docs:
            if doc.reserved or doc.stage not in {"active", "reviewed"}:
                continue
            if doc.signature_valid:
                continue
            frontmatter = dict(doc.frontmatter)
            if not frontmatter.get("status"):
                frontmatter["status"] = doc.stage
            frontmatter = self._sign_frontmatter(frontmatter, doc.body)
            serialized = self._serialize_markdown(frontmatter, doc.body)
            self._write_text_file(doc.path, serialized)

    def _load_documents(self) -> Tuple[List[OkfDocument], List[Dict[str, Any]], List[Dict[str, Any]]]:
        docs: List[OkfDocument] = []
        errors: List[Dict[str, Any]] = []
        warnings: List[Dict[str, Any]] = []
        if not os.path.isdir(self.okf_dir):
            errors.append({"path": "", "stage": "active", "reason": "OKF directory does not exist."})
            return docs, errors, warnings

        for path in self._list_markdown_files(self.okf_dir):
            rel = os.path.relpath(path, self.okf_dir).replace("\\", "/")
            raw = self._read_text_file(path)
            if raw is None:
                errors.append({"path": rel, "stage": "active", "reason": "Unreadable markdown file."})
                continue
            frontmatter, body, parse_error = self._parse_frontmatter_and_body(raw)
            if parse_error:
                errors.append({"path": rel, "stage": "active", "reason": parse_error})
                continue

            reserved = os.path.basename(path).lower() in RESERVED_BUNDLE_FILES
            stage = self._derive_stage(rel, frontmatter)
            schema_valid = True
            if not reserved:
                try:
                    model = OkfFrontmatterModel.parse_obj(frontmatter)
                    normalized = model.dict(exclude_none=True)
                    normalized.update(
                        {
                            k: v
                            for k, v in frontmatter.items()
                            if k not in normalized and v is not None
                        }
                    )
                    frontmatter = normalized
                    missing = self._missing_required_fields(frontmatter)
                    if missing:
                        schema_valid = False
                        errors.append(
                            {
                                "path": rel,
                                "stage": stage,
                                "reason": f"Missing required frontmatter fields: {', '.join(missing)}",
                            }
                        )
                except ValidationError as exc:
                    schema_valid = False
                    errors.append(
                        {
                            "path": rel,
                            "stage": stage,
                            "reason": f"Frontmatter schema error: {exc.errors()}",
                        }
                    )

            signature_required = self.require_signatures and (not reserved) and stage in {"active", "reviewed"}
            signature_valid = True
            signature_error = ""
            if signature_required:
                signature_valid, signature_error = self._verify_signature(frontmatter, body)
                if not signature_valid:
                    errors.append({"path": rel, "stage": stage, "reason": f"Signature invalid: {signature_error}"})

            trust_level = str(frontmatter.get("trust_level", "")).strip()
            trusted_for_active = trust_level in self.active_trust_levels
            if (not reserved) and stage == "active" and not trusted_for_active:
                warnings.append(
                    {
                        "path": rel,
                        "stage": stage,
                        "reason": (
                            f"Excluded from active index due to trust_level='{trust_level}'. "
                            f"Allowed: {sorted(self.active_trust_levels)}"
                        ),
                    }
                )

            eligible_for_active = (
                (not reserved)
                and stage == "active"
                and schema_valid
                and trusted_for_active
                and (signature_valid or not self.require_signatures)
            )

            docs.append(
                OkfDocument(
                    path=path,
                    rel_path=rel,
                    stage=stage,
                    frontmatter=frontmatter,
                    body=body,
                    reserved=reserved,
                    schema_valid=schema_valid,
                    signature_valid=signature_valid,
                    signature_error=signature_error,
                    trusted_for_active=trusted_for_active,
                    eligible_for_active_index=eligible_for_active,
                )
            )
        return docs, errors, warnings

    # ---------- Signature / canonicalization ----------

    def _verify_signature(self, frontmatter: Dict[str, Any], body: str) -> Tuple[bool, str]:
        key_id = str(frontmatter.get("key_id", "")).strip()
        signer = str(frontmatter.get("signer", "")).strip()
        provided = str(frontmatter.get("doc_signature", "")).strip()
        if not key_id or not signer or not provided:
            return False, "Missing key_id/signer/doc_signature."
        secret = self.signing_keys.get(key_id)
        if not secret:
            return False, f"Unknown key_id '{key_id}'."
        expected = self._compute_signature(frontmatter, body, secret)
        if not hmac.compare_digest(expected, provided):
            return False, "HMAC mismatch."
        return True, ""

    def _sign_frontmatter(self, frontmatter: Dict[str, Any], body: str) -> Dict[str, Any]:
        signed = dict(frontmatter)
        if not signed.get("key_id"):
            signed["key_id"] = self.default_key_id
        if not signed.get("signer"):
            signed["signer"] = self.default_signer
        if not signed.get("version"):
            signed["version"] = 1
        key_id = str(signed.get("key_id", "")).strip()
        secret = self.signing_keys.get(key_id, "")
        if not secret:
            raise RuntimeError(f"No signing secret configured for key_id '{key_id}'.")
        signed["doc_signature"] = self._compute_signature(signed, body, secret)
        return signed

    def _compute_signature(self, frontmatter: Dict[str, Any], body: str, secret: str) -> str:
        payload = self._canonical_signature_payload(frontmatter, body)
        return hmac.new(
            str(secret).encode("utf-8"),
            payload.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

    def _canonical_signature_payload(self, frontmatter: Dict[str, Any], body: str) -> str:
        data = dict(frontmatter)
        data.pop("doc_signature", None)
        canonical = {
            "frontmatter": data,
            "body_sha256": hashlib.sha256((body or "").encode("utf-8")).hexdigest(),
        }
        return json.dumps(canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=True)

    # ---------- Helpers ----------

    def _dedupe_by_latest(self, docs: List[OkfDocument]) -> List[OkfDocument]:
        by_id: Dict[str, OkfDocument] = {}
        for doc in docs:
            existing = by_id.get(doc.doc_id)
            if existing is None:
                by_id[doc.doc_id] = doc
                continue
            if self._parse_time(doc.updated_at) >= self._parse_time(existing.updated_at):
                by_id[doc.doc_id] = doc
        return sorted(by_id.values(), key=lambda d: d.rel_path)

    def _latest_doc(self, docs: List[OkfDocument]) -> Optional[OkfDocument]:
        if not docs:
            return None
        docs = sorted(docs, key=lambda d: self._parse_time(d.updated_at), reverse=True)
        return docs[0]

    def _parse_time(self, value: str) -> datetime.datetime:
        try:
            return datetime.datetime.fromisoformat((value or "").replace("Z", "+00:00"))
        except Exception:
            return datetime.datetime.fromtimestamp(0, tz=datetime.timezone.utc)

    def _derive_stage(self, rel_path: str, frontmatter: Dict[str, Any]) -> str:
        rel = rel_path.lower().replace("\\", "/")
        if rel.startswith("draft/"):
            return "draft"
        if rel.startswith("reviewed/") or rel.startswith("review/"):
            return "reviewed"
        if rel.startswith("active/") or rel.startswith("concepts/"):
            return "active"
        explicit = str(frontmatter.get("status", "")).strip().lower()
        if explicit in VALID_STAGES:
            return explicit
        return "active"

    def _missing_required_fields(self, frontmatter: Dict[str, Any]) -> List[str]:
        doc_type = str(frontmatter.get("type", "")).strip()
        required = self._required_frontmatter_fields(doc_type)
        return [field for field in required if self._is_blank(frontmatter.get(field))]

    def _required_frontmatter_fields(self, doc_type: str) -> List[str]:
        base_fields = ["type", "id", "title", "owner", "trust_level", "source", "updated_at"]
        by_type = {
            "service_topology": ["service_id", "environment", "criticality"],
            "runbook": ["alert_key", "target_service"],
            "policy_constraint": ["environment"],
            "approval_matrix": ["environment"],
            "action_template": ["action_type", "reversibility"],
            "incident_pattern": ["alert_key"],
        }
        return base_fields + by_type.get(doc_type, [])

    def _is_blank(self, value: Any) -> bool:
        if value is None:
            return True
        if isinstance(value, str):
            return not value.strip()
        if isinstance(value, list):
            return len(value) == 0
        return False

    def _environment_matches(self, candidate: Any, requested: str) -> bool:
        cand = str(candidate or "").strip().lower()
        req = (requested or "").strip().lower()
        if not req or not cand:
            return True
        return cand == req

    def _normalize_list(self, value: Any) -> List[str]:
        if value is None:
            return []
        if isinstance(value, list):
            return [str(v).strip() for v in value if str(v).strip()]
        if isinstance(value, str):
            s = value.strip()
            if not s:
                return []
            if s.startswith("[") and s.endswith("]"):
                inner = s[1:-1].strip()
                if not inner:
                    return []
                return [part.strip().strip("'\"") for part in inner.split(",") if part.strip()]
            return [part.strip() for part in s.split(",") if part.strip()]
        return [str(value).strip()]

    def _normalize_lower_list(self, value: Any) -> List[str]:
        return [v.lower() for v in self._normalize_list(value)]

    def _to_int(self, value: Any, default: int) -> int:
        try:
            return int(value)
        except Exception:
            return int(default)

    def _format_error(self, item: Dict[str, Any]) -> str:
        path = item.get("path", "")
        stage = item.get("stage", "")
        reason = item.get("reason", "")
        if path:
            return f"{path} ({stage}): {reason}"
        return reason

    def _list_markdown_files(self, root_dir: str) -> List[str]:
        paths: List[str] = []
        for current_root, _, files in os.walk(root_dir):
            for name in files:
                if name.lower().endswith(".md"):
                    paths.append(os.path.join(current_root, name))
        return sorted(paths)

    def _read_text_file(self, path: str) -> Optional[str]:
        try:
            with open(path, "r", encoding="utf-8") as f:
                return f.read()
        except Exception:
            return None

    def _write_text_file(self, path: str, content: str) -> None:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(content)

    def _parse_frontmatter_and_body(self, markdown: str) -> Tuple[Dict[str, Any], str, str]:
        lines = markdown.splitlines()
        if not lines:
            return {}, "", ""
        if lines[0].strip() != "---":
            return {}, markdown.strip(), ""

        close_index = None
        for i in range(1, len(lines)):
            if lines[i].strip() == "---":
                close_index = i
                break
        if close_index is None:
            return {}, "", "frontmatter start found but closing '---' delimiter is missing"

        frontmatter_lines = lines[1:close_index]
        body = "\n".join(lines[close_index + 1 :]).strip()
        frontmatter: Dict[str, Any] = {}
        for raw in frontmatter_lines:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if ":" not in line:
                continue
            key, value = line.split(":", 1)
            frontmatter[key.strip()] = self._parse_frontmatter_scalar(value.strip())
        return frontmatter, body, ""

    def _parse_frontmatter_scalar(self, value: str) -> Any:
        if not value:
            return ""
        if value.lower() in ("true", "false"):
            return value.lower() == "true"
        if re.fullmatch(r"-?\d+", value):
            try:
                return int(value)
            except Exception:
                return value
        if re.fullmatch(r"-?\d+\.\d+", value):
            try:
                return float(value)
            except Exception:
                return value
        if value.startswith("[") and value.endswith("]"):
            inner = value[1:-1].strip()
            if not inner:
                return []
            return [part.strip().strip("'\"") for part in inner.split(",") if part.strip()]
        return value.strip().strip("'\"")

    def _serialize_markdown(self, frontmatter: Dict[str, Any], body: str) -> str:
        preferred = [
            "type",
            "id",
            "title",
            "environment",
            "alert_key",
            "target_service",
            "action_type",
            "reversibility",
            "risk_default",
            "service_id",
            "criticality",
            "owner",
            "trust_level",
            "source",
            "updated_at",
            "status",
            "version",
            "key_id",
            "signer",
            "doc_signature",
        ]
        remaining = sorted(k for k in frontmatter.keys() if k not in preferred)
        keys = [k for k in preferred if k in frontmatter] + remaining
        lines = ["---"]
        for key in keys:
            val = frontmatter.get(key)
            if val is None:
                continue
            lines.append(f"{key}: {self._format_frontmatter_value(val)}")
        lines.append("---")
        text_body = (body or "").strip()
        if text_body:
            lines.append("")
            lines.append(text_body)
        return "\n".join(lines) + "\n"

    def _format_frontmatter_value(self, value: Any) -> str:
        if isinstance(value, bool):
            return "true" if value else "false"
        if isinstance(value, (int, float)):
            return str(value)
        if isinstance(value, list):
            if not value:
                return "[]"
            rendered = ", ".join(json.dumps(str(v), ensure_ascii=True) for v in value)
            return f"[{rendered}]"
        return str(value)

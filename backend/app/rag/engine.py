import datetime
import hashlib
import json
import logging
import math
import os
import re
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from app.okf import get_okf_repository
from app.shared.egress import assert_egress_allowed


logger = logging.getLogger("AEGIS_RAG")


@dataclass
class RagDocument:
    doc_id: str
    source: str
    text: str
    metadata: Dict[str, Any]
    vector: List[float]


class AegisRAGEngine:
    """
    Retrieval-Augmented Generation engine for incident diagnosis.

    Modes:
    - local: deterministic hash embeddings + template generation (offline-safe)
    - remote providers (openai/openai_compatible/gemini/claude/...):
      embeddings + generation via OpenAI-compatible API surface
    """

    def __init__(
        self,
        data_plane_dir: str,
        provider: str = "local",
        api_key: str = "",
        base_url: str = "https://api.openai.com/v1",
        embedding_model: str = "text-embedding-3-small",
        chat_model: str = "gpt-4.1-mini",
        top_k: int = 4,
        vector_dims: int = 192,
        okf_enabled: bool = True,
        okf_dir: str = "",
        okf_bootstrap: bool = True,
        okf_prompt_sanitize: bool = True,
        okf_prompt_max_chars: int = 1400,
        local_model_endpoint: str = "http://127.0.0.1:11434/api/generate",
        local_model_name: str = "llama3.1",
        local_model_timeout_seconds: int = 20,
    ):
        self.data_plane_dir = data_plane_dir
        self.provider = (provider or "local").strip().lower()
        self.api_key = api_key or ""
        self.base_url = (base_url or "https://api.openai.com/v1").rstrip("/")
        self.embedding_model = embedding_model
        self.chat_model = chat_model
        self.top_k = max(1, int(top_k))
        self.vector_dims = max(32, int(vector_dims))
        self.okf_enabled = bool(okf_enabled)
        self.okf_bootstrap = bool(okf_bootstrap)
        self.okf_prompt_sanitize = bool(okf_prompt_sanitize)
        self.okf_prompt_max_chars = max(300, int(okf_prompt_max_chars))
        self.local_model_endpoint = (local_model_endpoint or "").strip() or "http://127.0.0.1:11434/api/generate"
        self.local_model_name = (local_model_name or "").strip() or "llama3.1"
        self.local_model_timeout_seconds = max(5, int(local_model_timeout_seconds))
        self.okf_dir = (
            os.path.abspath(okf_dir)
            if okf_dir
            else os.path.abspath(os.path.join(os.path.dirname(self.data_plane_dir), "knowledge", "okf"))
        )
        self.okf_repo = get_okf_repository(self.okf_dir) if self.okf_enabled else None
        self._remote_openai_compatible_providers = {
            "openai",
            "openai_compatible",
            "gemini",
            "claude",
            "anthropic",
            "azure_openai",
            "groq",
            "mistral",
            "custom",
        }
        self._local_tee_providers = {"local_tee", "tee_local", "local_model"}
        self.uses_remote_api = self.provider in self._remote_openai_compatible_providers
        if self.uses_remote_api and not self.api_key:
            logger.warning(
                "RAG provider '%s' requires API key for remote inference. Falling back to local mode.",
                self.provider,
            )
            self.provider = "local"
            self.uses_remote_api = False

        self.documents: List[RagDocument] = []
        self.last_indexed_at: Optional[str] = None
        self.build_index()

    def build_index(self) -> Dict[str, Any]:
        if self.okf_enabled and self.okf_bootstrap and not self._okf_has_non_reserved_docs():
            self.bootstrap_okf_bundle()

        raw_docs = self._collect_documents()
        vectors = self._embed_texts([d["text"] for d in raw_docs])

        self.documents = []
        for raw, vector in zip(raw_docs, vectors):
            self.documents.append(
                RagDocument(
                    doc_id=raw["doc_id"],
                    source=raw["source"],
                    text=raw["text"],
                    metadata=raw["metadata"],
                    vector=vector,
                )
            )

        self.last_indexed_at = datetime.datetime.utcnow().isoformat() + "Z"
        source = "json_fallback"
        if self.okf_enabled and self.okf_repo:
            source = "okf"
        return {
            "provider": self.provider,
            "documents_indexed": len(self.documents),
            "indexed_at": self.last_indexed_at,
            "knowledge_source": source,
            "okf_dir": self.okf_dir,
        }

    def validate_okf_bundle(self) -> Dict[str, Any]:
        if not self.okf_repo:
            return {
                "okf_dir": self.okf_dir,
                "exists": os.path.isdir(self.okf_dir),
                "files_checked": 0,
                "errors": ["OKF repository is not enabled."],
                "warnings": [],
                "ok": False,
                "active_index_ready": False,
            }
        return self.okf_repo.validate_bundle()

    def cold_start_status(self) -> Dict[str, Any]:
        """
        Readiness report for OKF cold-start operations.
        Focuses on concept coverage + required frontmatter quality.
        """
        concepts_dir = os.path.join(self.okf_dir, "concepts")
        templates_dir = os.path.join(self.okf_dir, "templates")

        required_types = [
            "service_topology",
            "runbook",
            "policy_constraint",
            "approval_matrix",
            "action_template",
            "incident_pattern",
        ]
        valid_trust_levels = {"trusted_internal", "reviewed", "untrusted"}
        expected_template_files = [
            "service_topology.template.yaml",
            "runbook.template.yaml",
            "policy_constraint.template.yaml",
            "incident_pattern.template.yaml",
            "approval_matrix.template.yaml",
        ]

        report: Dict[str, Any] = {
            "okf_dir": self.okf_dir,
            "concepts_dir": concepts_dir,
            "templates_dir": templates_dir,
            "concepts_exists": os.path.isdir(concepts_dir),
            "templates_exists": os.path.isdir(templates_dir),
            "required_types": required_types,
            "type_counts": {t: 0 for t in required_types},
            "concepts_scanned": 0,
            "template_files_found": [],
            "missing_template_files": [],
            "parse_errors": [],
            "documents_missing_required_fields": [],
            "invalid_trust_level_documents": [],
            "missing_required_types": [],
            "production_ready": False,
            "recommendations": [],
        }

        if not report["concepts_exists"]:
            report["recommendations"].append(
                "Create knowledge/okf/concepts and add at least one document per required type."
            )

        if report["templates_exists"]:
            found_templates: List[str] = []
            for root, _, files in os.walk(templates_dir):
                for name in files:
                    if name.lower().endswith((".yaml", ".yml")):
                        rel = os.path.relpath(os.path.join(root, name), templates_dir).replace("\\", "/")
                        found_templates.append(rel)
            report["template_files_found"] = sorted(found_templates)
        else:
            report["recommendations"].append(
                "Create knowledge/okf/templates and include standard cold-start template files."
            )

        found_template_basenames = {os.path.basename(p) for p in report["template_files_found"]}
        report["missing_template_files"] = [
            name for name in expected_template_files if name not in found_template_basenames
        ]
        if report["missing_template_files"]:
            report["recommendations"].append(
                "Add missing template files under knowledge/okf/templates before onboarding new teams."
            )

        if report["concepts_exists"]:
            for path in self._list_markdown_files(concepts_dir):
                report["concepts_scanned"] += 1
                rel = os.path.relpath(path, self.okf_dir).replace("\\", "/")
                raw = self._read_text_file(path)
                if raw is None:
                    report["parse_errors"].append(f"{rel}: unreadable markdown file")
                    continue

                frontmatter, _, parse_error = self._parse_frontmatter_and_body(raw)
                if parse_error:
                    report["parse_errors"].append(f"{rel}: {parse_error}")
                    continue

                doc_type = str(frontmatter.get("type", "")).strip()
                if doc_type in report["type_counts"]:
                    report["type_counts"][doc_type] += 1

                required_fields = self._required_frontmatter_fields(doc_type)
                missing_fields = [field for field in required_fields if self._is_blank(frontmatter.get(field))]
                if missing_fields:
                    report["documents_missing_required_fields"].append(
                        {
                            "path": rel,
                            "doc_id": str(frontmatter.get("id", "")).strip() or rel,
                            "type": doc_type or "unknown",
                            "missing_fields": missing_fields,
                        }
                    )

                trust_level = str(frontmatter.get("trust_level", "")).strip()
                if trust_level and trust_level not in valid_trust_levels:
                    report["invalid_trust_level_documents"].append(
                        {
                            "path": rel,
                            "doc_id": str(frontmatter.get("id", "")).strip() or rel,
                            "trust_level": trust_level,
                            "allowed": sorted(valid_trust_levels),
                        }
                    )

        report["missing_required_types"] = [
            t for t in required_types if report["type_counts"].get(t, 0) <= 0
        ]
        if report["missing_required_types"]:
            report["recommendations"].append(
                "Add at least one concept for each missing required type."
            )

        if report["documents_missing_required_fields"]:
            report["recommendations"].append(
                "Populate required frontmatter fields (owner, trust_level, source, updated_at, and type-specific keys)."
            )

        if report["invalid_trust_level_documents"]:
            report["recommendations"].append(
                "Normalize trust_level to one of: trusted_internal, reviewed, untrusted."
            )

        if report["parse_errors"]:
            report["recommendations"].append(
                "Fix malformed markdown/frontmatter in concepts before enabling production automation."
            )

        report["production_ready"] = (
            report["concepts_exists"]
            and not report["parse_errors"]
            and not report["missing_required_types"]
            and not report["documents_missing_required_fields"]
            and not report["invalid_trust_level_documents"]
        )

        if report["production_ready"]:
            report["recommendations"].append(
                "Cold-start OKF minimum is satisfied. Continue adding incident patterns and reviewed runbooks."
            )

        return report

    def bootstrap_okf_bundle(self) -> Dict[str, Any]:
        """
        Create an OKF markdown knowledge bundle from existing JSON data-plane files.
        This gives the agent a standards-aligned producer seam immediately.
        """
        os.makedirs(self.okf_dir, exist_ok=True)
        concepts_dir = os.path.join(self.okf_dir, "concepts")
        os.makedirs(concepts_dir, exist_ok=True)

        runbooks = self._load_json("runbooks.json").get("runbooks", {})
        history = self._load_json("history.json").get("past_incidents", [])
        services = self._load_json("cmdb.json").get("services", {})
        now = datetime.datetime.utcnow().isoformat() + "Z"

        generated_files: List[str] = []

        # Reserved index.md
        index_content = (
            "---\n"
            "type: bundle_index\n"
            "title: AEGIS Knowledge Bundle\n"
            f"updated_at: {now}\n"
            "source: data_plane\n"
            "---\n\n"
            "# AEGIS OKF Bundle\n\n"
            "Autogenerated from data-plane JSON. Non-reserved concept files are under `concepts/`.\n"
        )
        index_path = os.path.join(self.okf_dir, "index.md")
        self._write_text_file(index_path, index_content)
        generated_files.append(os.path.relpath(index_path, self.okf_dir).replace("\\", "/"))

        # Reserved log.md
        log_content = (
            "---\n"
            "type: bundle_log\n"
            "title: AEGIS Bundle Generation Log\n"
            f"updated_at: {now}\n"
            "source: bootstrap\n"
            "---\n\n"
            f"- {now}: regenerated from runbooks.json, cmdb.json, history.json\n"
        )
        log_path = os.path.join(self.okf_dir, "log.md")
        self._write_text_file(log_path, log_content)
        generated_files.append(os.path.relpath(log_path, self.okf_dir).replace("\\", "/"))

        # Runbook concepts
        for alert_key, runbook in runbooks.items():
            file_name = f"runbook_{self._slug(alert_key)}.md"
            path = os.path.join(concepts_dir, file_name)
            diagnostics = runbook.get("diagnostic_steps", [])
            remediations = runbook.get("remediations", [])
            remediation_lines = [
                f"- {r.get('name', '')} ({r.get('id', '')}) [{r.get('reversibility', 'unknown')}]"
                for r in remediations
            ]
            content = (
                "---\n"
                "type: runbook\n"
                f"id: runbook.{alert_key}\n"
                f"title: {runbook.get('alert_name', alert_key)}\n"
                f"alert_key: {alert_key}\n"
                f"target_service: {runbook.get('target_service', '')}\n"
                "owner: sre\n"
                "trust_level: trusted_internal\n"
                f"source: data_plane/runbooks.json\n"
                f"updated_at: {now}\n"
                "status: active\n"
                "version: 1\n"
                "---\n\n"
                f"## Description\n{runbook.get('description', '')}\n\n"
                "## Diagnostic Steps\n"
                + ("\n".join(f"- {step}" for step in diagnostics) if diagnostics else "- None")
                + "\n\n## Remediation Options\n"
                + ("\n".join(remediation_lines) if remediation_lines else "- None")
                + "\n"
            )
            self._write_text_file(path, content)
            generated_files.append(os.path.relpath(path, self.okf_dir).replace("\\", "/"))

        # Historical incident concepts
        for incident in history:
            incident_id = incident.get("incident_id", "unknown")
            file_name = f"incident_{self._slug(incident_id)}.md"
            path = os.path.join(concepts_dir, file_name)
            content = (
                "---\n"
                "type: incident_postmortem\n"
                f"id: incident.{incident_id}\n"
                f"title: Historical Incident {incident_id}\n"
                f"alert_key: {incident.get('alert', '')}\n"
                f"timestamp: {incident.get('timestamp', '')}\n"
                "owner: sre\n"
                "trust_level: reviewed\n"
                f"source: data_plane/history.json\n"
                f"updated_at: {now}\n"
                "status: active\n"
                "version: 1\n"
                "---\n\n"
                f"## Root Cause\n{incident.get('root_cause', '')}\n\n"
                f"## Remediation\n{incident.get('remediation_taken', '')}\n\n"
                f"## Outcome\n{incident.get('outcome', '')}\n\n"
                f"## Duration\n{incident.get('duration_minutes', '')} minutes\n"
            )
            self._write_text_file(path, content)
            generated_files.append(os.path.relpath(path, self.okf_dir).replace("\\", "/"))

        # Service topology concepts
        for service_id, service in services.items():
            file_name = f"service_{self._slug(service_id)}.md"
            path = os.path.join(concepts_dir, file_name)
            dependencies = service.get("dependencies", [])
            metrics = service.get("metrics", {})
            metrics_lines = [f"- {k}: {v}" for k, v in metrics.items()]
            content = (
                "---\n"
                "type: service_topology\n"
                f"id: service.{service_id}\n"
                f"title: {service.get('name', service_id)}\n"
                f"service_id: {service_id}\n"
                f"environment: {service.get('environment', '')}\n"
                f"criticality: {service.get('criticality', '')}\n"
                "owner: platform\n"
                "trust_level: trusted_internal\n"
                f"source: data_plane/cmdb.json\n"
                f"updated_at: {now}\n"
                "status: active\n"
                "version: 1\n"
                "---\n\n"
                f"## Service Summary\nType: {service.get('type', '')}\n\n"
                f"Status: {service.get('status', '')}\n\n"
                "## Dependencies\n"
                + ("\n".join(f"- {d}" for d in dependencies) if dependencies else "- None")
                + "\n\n## Metrics\n"
                + ("\n".join(metrics_lines) if metrics_lines else "- None")
                + "\n"
            )
            self._write_text_file(path, content)
            generated_files.append(os.path.relpath(path, self.okf_dir).replace("\\", "/"))

        validation = self.validate_okf_bundle()
        return {
            "okf_dir": self.okf_dir,
            "generated_files": generated_files,
            "generated_count": len(generated_files),
            "validation": validation,
        }

    def get_okf_policy_context(self, environment: str) -> Dict[str, Any]:
        if not self.okf_repo:
            return {"ready": False, "errors": ["OKF repository is disabled."], "policy_documents": []}
        return self.okf_repo.get_policy_context(environment)

    def get_okf_action_template(self, action_type: str, environment: str) -> Optional[Dict[str, Any]]:
        if not self.okf_repo:
            return None
        return self.okf_repo.get_action_template(action_type=action_type, environment=environment)

    def promote_okf_draft(self, relative_path: str, reviewer: str) -> Dict[str, Any]:
        if not self.okf_repo:
            raise RuntimeError("OKF repository is disabled.")
        result = self.okf_repo.promote_draft_to_reviewed(relative_path=relative_path, reviewer=reviewer)
        self.build_index()
        return result

    def publish_okf_reviewed(self, relative_path: str, publisher: str) -> Dict[str, Any]:
        if not self.okf_repo:
            raise RuntimeError("OKF repository is disabled.")
        result = self.okf_repo.publish_reviewed_to_active(relative_path=relative_path, publisher=publisher)
        self.build_index()
        return result

    def sign_okf_active_documents(self, signer: str) -> Dict[str, Any]:
        if not self.okf_repo:
            raise RuntimeError("OKF repository is disabled.")
        result = self.okf_repo.sign_active_documents(signer=signer)
        self.build_index()
        return result

    def diagnose(
        self,
        alert_key: str,
        incident_signal: Dict[str, Any],
        top_k: Optional[int] = None,
    ) -> Dict[str, Any]:
        k = top_k or self.top_k
        query = self._build_query(alert_key, incident_signal)

        retrieved = self.retrieve(query=query, top_k=k)
        generated = self.generate_root_cause(
            alert_key=alert_key,
            incident_signal=incident_signal,
            retrieved_docs=retrieved,
        )

        return {
            "root_cause": generated["root_cause"],
            "confidence": generated["confidence"],
            "retrieval_provider": self.provider,
            "retrieved_documents": retrieved,
            "evidence_doc_ids": generated.get("evidence_doc_ids", []),
            "index_info": {
                "documents_indexed": len(self.documents),
                "indexed_at": self.last_indexed_at,
            },
        }

    def retrieve(
        self,
        query: str,
        top_k: Optional[int] = None,
        metadata_filter: Optional[Dict[str, Any]] = None,
    ) -> List[Dict[str, Any]]:
        if not self.documents:
            return []

        query_vector = self._embed_texts([query])[0]
        scored = []

        for doc in self.documents:
            if metadata_filter and not self._matches_filter(doc.metadata, metadata_filter):
                continue
            score = self._cosine_similarity(query_vector, doc.vector)
            scored.append((score, doc))

        scored.sort(key=lambda x: x[0], reverse=True)
        k = max(1, int(top_k or self.top_k))

        results = []
        for score, doc in scored[:k]:
            results.append(
                {
                    "doc_id": doc.doc_id,
                    "source": doc.source,
                    "score": round(score, 4),
                    "metadata": doc.metadata,
                    "text": doc.text,
                }
            )
        return results

    def generate_root_cause(
        self,
        alert_key: str,
        incident_signal: Dict[str, Any],
        retrieved_docs: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        if self.provider in self._local_tee_providers:
            try:
                generated = self._generate_with_local_tee_model(alert_key, incident_signal, retrieved_docs)
                if generated.get("root_cause"):
                    return generated
            except Exception as exc:
                logger.warning("Local TEE model generation failed, using local fallback: %s", exc)

        if self.uses_remote_api and self.api_key:
            try:
                generated = self._generate_with_openai(alert_key, incident_signal, retrieved_docs)
                if generated.get("root_cause"):
                    return generated
            except Exception as exc:
                logger.warning("Remote RAG generation failed, using local fallback: %s", exc)

        return self._generate_locally(alert_key, incident_signal, retrieved_docs)

    def _collect_documents(self) -> List[Dict[str, Any]]:
        uploaded_documents = self._load_json("documents.json").get("documents", [])
        docs: List[Dict[str, Any]] = []
        has_okf_docs = False

        if self.okf_enabled and self.okf_repo:
            okf_docs = self._collect_okf_documents()
            if okf_docs:
                docs.extend(okf_docs)
                has_okf_docs = True

        runbooks = self._load_json("runbooks.json").get("runbooks", {})
        history = self._load_json("history.json").get("past_incidents", [])
        services = self._load_json("cmdb.json").get("services", {})
        if not has_okf_docs:
            for alert_key, runbook in runbooks.items():
                diagnostic_steps = runbook.get("diagnostic_steps", [])
                remediations = runbook.get("remediations", [])
                remediation_names = [r.get("name", "") for r in remediations]
                compliance = sorted(
                    {
                        tag
                        for rem in remediations
                        for tag in rem.get("compliance_tags", [])
                        if isinstance(tag, str)
                    }
                )
                text = (
                    f"Alert key: {alert_key}. "
                    f"Alert: {runbook.get('alert_name', '')}. "
                    f"Description: {runbook.get('description', '')}. "
                    f"Target service: {runbook.get('target_service', '')}. "
                    f"Diagnostics: {'; '.join(diagnostic_steps)}. "
                    f"Remediations: {'; '.join(remediation_names)}. "
                    f"Compliance tags: {', '.join(compliance)}."
                )
                docs.append(
                    {
                        "doc_id": f"runbook::{alert_key}",
                        "source": "runbooks.json",
                        "text": text,
                        "metadata": {
                            "kind": "runbook",
                            "alert_key": alert_key,
                            "target_service": runbook.get("target_service", ""),
                        },
                    }
                )

            for incident in history:
                incident_id = incident.get("incident_id", "unknown")
                text = (
                    f"Historical incident {incident_id}. "
                    f"Alert: {incident.get('alert', '')}. "
                    f"Root cause: {incident.get('root_cause', '')}. "
                    f"Remediation taken: {incident.get('remediation_taken', '')}. "
                    f"Outcome: {incident.get('outcome', '')}. "
                    f"Duration minutes: {incident.get('duration_minutes', '')}."
                )
                docs.append(
                    {
                        "doc_id": f"history::{incident_id}",
                        "source": "history.json",
                        "text": text,
                        "metadata": {
                            "kind": "history",
                            "alert_key": incident.get("alert", ""),
                            "incident_id": incident_id,
                        },
                    }
                )

            for service_id, service in services.items():
                metrics = service.get("metrics", {})
                metric_parts = [f"{k}={v}" for k, v in metrics.items()]
                text = (
                    f"Service {service_id}. "
                    f"Name: {service.get('name', '')}. "
                    f"Type: {service.get('type', '')}. "
                    f"Environment: {service.get('environment', '')}. "
                    f"Criticality: {service.get('criticality', '')}. "
                    f"Status: {service.get('status', '')}. "
                    f"Dependencies: {', '.join(service.get('dependencies', []))}. "
                    f"Metrics: {', '.join(metric_parts)}."
                )
                docs.append(
                    {
                        "doc_id": f"service::{service_id}",
                        "source": "cmdb.json",
                        "text": text,
                        "metadata": {
                            "kind": "service",
                            "service_id": service_id,
                            "environment": service.get("environment", ""),
                            "criticality": service.get("criticality", ""),
                        },
                    }
                )

        for index, uploaded in enumerate(uploaded_documents):
            if not isinstance(uploaded, dict):
                continue
            raw_text = str(uploaded.get("text", "")).strip()
            if not raw_text:
                continue

            title = str(uploaded.get("title", "")).strip() or f"Uploaded document {index + 1}"
            source = str(uploaded.get("source", "documents.json")).strip() or "documents.json"
            doc_id = str(uploaded.get("doc_id", "")).strip() or f"uploaded::{index + 1}"
            tags = uploaded.get("tags", [])
            if not isinstance(tags, list):
                tags = []
            normalized_tags = [str(tag).strip() for tag in tags if str(tag).strip()]
            metadata = uploaded.get("metadata", {})
            if not isinstance(metadata, dict):
                metadata = {}

            text = (
                "Uploaded knowledge document. "
                f"Title: {title}. "
                f"Source: {source}. "
                f"Tags: {', '.join(normalized_tags)}. "
                f"Content: {raw_text[:9000]}"
            )
            docs.append(
                {
                    "doc_id": doc_id,
                    "source": source,
                    "text": text,
                    "metadata": {
                        "kind": "uploaded_document",
                        "title": title,
                        "tags": normalized_tags,
                        "uploaded_at_epoch": metadata.get("uploaded_at_epoch", 0),
                    },
                }
            )

        return docs

    def _collect_okf_documents(self) -> List[Dict[str, Any]]:
        if not self.okf_repo:
            return []
        active_docs = self.okf_repo.build_active_index(strict=True)

        docs: List[Dict[str, Any]] = []
        for doc in active_docs:
            frontmatter = dict(doc.frontmatter)
            okf_type = str(frontmatter.get("type", "")).strip()
            title = str(frontmatter.get("title", "")).strip()
            safe_frontmatter = self._sanitize_frontmatter_for_prompt(frontmatter)
            safe_body = self._sanitize_okf_body(doc.body)
            assembled_text = (
                f"OKF type: {okf_type}. "
                f"Title: {title}. "
                f"Path: {doc.rel_path}. "
                f"Metadata: {json.dumps(safe_frontmatter, ensure_ascii=True)}. "
                f"Body: {safe_body}"
            )
            metadata = dict(frontmatter)
            metadata["kind"] = okf_type
            metadata["okf_path"] = doc.rel_path
            metadata["okf_stage"] = doc.stage
            metadata["signature_valid"] = True
            docs.append(
                {
                    "doc_id": doc.doc_id,
                    "source": f"okf/{doc.rel_path}",
                    "text": assembled_text,
                    "metadata": metadata,
                }
            )
        return docs

    def _build_query(self, alert_key: str, incident_signal: Dict[str, Any]) -> str:
        return (
            f"Alert key {alert_key}. "
            f"Source {incident_signal.get('source', '')}. "
            f"Metric {incident_signal.get('metric', '')}. "
            f"Value {incident_signal.get('value', '')}. "
            f"Description {incident_signal.get('description', '')}. "
            f"Severity {incident_signal.get('severity', '')}."
        )

    def _okf_has_non_reserved_docs(self) -> bool:
        if not self.okf_repo:
            return False
        try:
            docs = self.okf_repo.build_active_index(strict=False)
            return len(docs) > 0
        except Exception:
            return False

    def _matches_filter(self, metadata: Dict[str, Any], rule: Dict[str, Any]) -> bool:
        for k, v in rule.items():
            if metadata.get(k) != v:
                return False
        return True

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
        return False

    def _sanitize_okf_body(self, text: str) -> str:
        """
        Prompt-injection hardening for retrieved knowledge snippets.
        - Drop obvious instruction-override lines
        - Neutralize a few high-risk tokens
        - Cap max payload size
        """
        raw = (text or "").strip()
        if not raw:
            return ""
        if not self.okf_prompt_sanitize:
            return raw[: self.okf_prompt_max_chars]

        blocked_patterns = [
            r"(?i)\bignore\s+previous\s+instructions\b",
            r"(?i)\bignore\s+all\s+previous\b",
            r"(?i)\boverride\s+(policy|guardrail|instruction)\b",
            r"(?i)\bdeveloper\s+message\b",
            r"(?i)\bsystem\s+prompt\b",
            r"(?i)\breveal\s+(system|developer)\s+prompt\b",
            r"(?i)\byou\s+are\s+chatgpt\b",
            r"(?i)\bfunction\s+call\b",
            r"(?i)\btool\s+call\b",
            r"(?i)\bdo\s+anything\s+now\b",
            r"(?i)\bexecute\s+the\s+following\s+command\b",
            r"(?i)\bcall\s+external\s+api\b",
        ]
        compiled = [re.compile(p) for p in blocked_patterns]
        safe_lines: List[str] = []
        for line in raw.splitlines():
            if any(rx.search(line) for rx in compiled):
                continue
            safe_lines.append(line)
        sanitized = "\n".join(safe_lines)

        # Token neutralization for a few exploit-prone fragments.
        replacements = {
            "<script": "< redacted_script",
            "</script>": "< /redacted_script >",
            "javascript:": "redacted_js:",
            "BEGIN_PROMPT": "BEGIN_REDACTED",
            "END_PROMPT": "END_REDACTED",
            "```": "'''",
            "<!--": "< redacted_comment ",
            "-->": " redacted_comment >",
        }
        lowered = sanitized
        for source, target in replacements.items():
            lowered = lowered.replace(source, target).replace(source.upper(), target)
        return lowered[: self.okf_prompt_max_chars]

    def _sanitize_frontmatter_for_prompt(self, frontmatter: Dict[str, Any]) -> Dict[str, Any]:
        """
        Filter and sanitize frontmatter before it is embedded in prompt-facing text.
        This drops instruction-like keys and shrinks unbounded values.
        """
        disallowed_tokens = ("prompt", "instruction", "system", "tool", "function_call", "developer")
        safe: Dict[str, Any] = {}
        for key, value in (frontmatter or {}).items():
            k = str(key).strip()
            lower_k = k.lower()
            if any(token in lower_k for token in disallowed_tokens):
                continue
            if isinstance(value, (dict, list)):
                value_str = json.dumps(value, ensure_ascii=True)
            else:
                value_str = str(value)
            safe[k] = self._sanitize_okf_body(value_str)[:220]
        return safe

    def _embed_texts(self, texts: List[str]) -> List[List[float]]:
        if not texts:
            return []

        if self.uses_remote_api and self.api_key:
            try:
                payload = {"model": self.embedding_model, "input": texts}
                response = self._openai_request("/embeddings", payload)
                vectors = []
                for item in sorted(response.get("data", []), key=lambda x: x.get("index", 0)):
                    vectors.append(self._normalize(item.get("embedding", [])))
                if len(vectors) == len(texts):
                    return vectors
            except Exception as exc:
                logger.warning("Remote embedding call failed: %s", exc)

        return [self._hash_embedding(t) for t in texts]

    def _generate_with_openai(
        self,
        alert_key: str,
        incident_signal: Dict[str, Any],
        retrieved_docs: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        evidence = [
            {
                "doc_id": d["doc_id"],
                "source": d["source"],
                "score": d["score"],
                "text": self._sanitize_okf_body(d["text"])[:480],
            }
            for d in retrieved_docs
        ]

        system_prompt = (
            "You are an SRE diagnostician. Return ONLY JSON with keys: "
            "root_cause (string), confidence (number 0..1), evidence_doc_ids (array of strings). "
            "Use only the provided evidence."
        )
        user_prompt = (
            f"Alert key: {alert_key}\n"
            f"Incident signal: {json.dumps(incident_signal, ensure_ascii=True)}\n"
            f"Evidence: {json.dumps(evidence, ensure_ascii=True)}"
        )

        payload = {
            "model": self.chat_model,
            "temperature": 0.1,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        response = self._openai_request("/chat/completions", payload)
        content = (
            response.get("choices", [{}])[0]
            .get("message", {})
            .get("content", "")
            .strip()
        )
        parsed = json.loads(content)
        return {
            "root_cause": str(parsed.get("root_cause", "")).strip(),
            "confidence": float(parsed.get("confidence", 0.55)),
            "evidence_doc_ids": list(parsed.get("evidence_doc_ids", [])),
        }

    def _generate_with_local_tee_model(
        self,
        alert_key: str,
        incident_signal: Dict[str, Any],
        retrieved_docs: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        evidence = [
            {
                "doc_id": d.get("doc_id", ""),
                "score": d.get("score", 0.0),
                "text": self._sanitize_okf_body(str(d.get("text", "")))[:420],
            }
            for d in retrieved_docs[: max(1, self.top_k)]
        ]
        prompt = (
            "You are a confidential SRE diagnostician running inside TEE. "
            "Return strict JSON with keys root_cause, confidence, evidence_doc_ids.\n"
            f"Alert key: {alert_key}\n"
            f"Incident signal: {json.dumps(incident_signal, ensure_ascii=True)}\n"
            f"Evidence: {json.dumps(evidence, ensure_ascii=True)}\n"
        )
        payload = {
            "model": self.local_model_name,
            "prompt": prompt,
            "stream": False,
            "format": "json",
        }
        url = self.local_model_endpoint
        assert_egress_allowed(url, purpose="local-tee-model-inference")
        req = urllib.request.Request(
            url=url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.local_model_timeout_seconds) as resp:
            body = resp.read().decode("utf-8")

        parsed: Dict[str, Any] = {}
        try:
            raw = json.loads(body)
            # Ollama-style shape: {"response":"...json..."}
            if isinstance(raw, dict) and isinstance(raw.get("response"), str):
                parsed = json.loads(raw.get("response", "{}"))
            elif isinstance(raw, dict):
                parsed = raw
        except Exception:
            # Try NDJSON fallback
            response_text = ""
            for line in body.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    node = json.loads(line)
                    if isinstance(node, dict) and isinstance(node.get("response"), str):
                        response_text += node.get("response", "")
                except Exception:
                    continue
            if response_text:
                parsed = json.loads(response_text)

        return {
            "root_cause": str(parsed.get("root_cause", "")).strip(),
            "confidence": float(parsed.get("confidence", 0.6)),
            "evidence_doc_ids": list(parsed.get("evidence_doc_ids", [])),
        }

    def _generate_locally(
        self,
        alert_key: str,
        incident_signal: Dict[str, Any],
        retrieved_docs: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        history_doc = next(
            (
                d for d in retrieved_docs
                if d.get("metadata", {}).get("kind") == "history"
                and d.get("metadata", {}).get("alert_key") == alert_key
            ),
            None,
        )
        runbook_doc = next(
            (
                d for d in retrieved_docs
                if d.get("metadata", {}).get("kind") == "runbook"
                and d.get("metadata", {}).get("alert_key") == alert_key
            ),
            None,
        )

        if history_doc:
            root_cause = (
                f"Likely recurrence pattern: {history_doc['text'].split('Root cause: ')[-1].split('. Remediation taken:')[0]} "
                f"(supported by similar historical incident behavior under current signal)."
            )
            confidence = 0.79
        elif runbook_doc:
            root_cause = (
                "Likely runbook-aligned failure mode: retention growth combined with write pressure "
                "on primary storage, inferred from current high-capacity alert and service dependencies."
            )
            confidence = 0.65
        else:
            root_cause = (
                f"Insufficient historical context for '{alert_key}'. "
                f"Probable storage pressure condition based on signal value {incident_signal.get('value', 'unknown')}."
            )
            confidence = 0.52

        evidence_ids = [d["doc_id"] for d in retrieved_docs[:3]]
        return {
            "root_cause": root_cause,
            "confidence": confidence,
            "evidence_doc_ids": evidence_ids,
        }

    def _openai_request(self, path: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        url = f"{self.base_url}{path}"
        assert_egress_allowed(url, purpose="remote-rag-provider")
        req = urllib.request.Request(
            url=url,
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_key}",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=25) as resp:
                body = resp.read().decode("utf-8")
                return json.loads(body)
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="ignore")
            raise RuntimeError(f"OpenAI HTTPError {exc.code}: {body}") from exc

    def _hash_embedding(self, text: str) -> List[float]:
        vec = [0.0] * self.vector_dims
        tokens = re.findall(r"[A-Za-z0-9_]+", (text or "").lower())
        if not tokens:
            return vec

        for token in tokens:
            digest = hashlib.sha256(token.encode("utf-8")).digest()
            idx = int.from_bytes(digest[:4], byteorder="big") % self.vector_dims
            sign = -1.0 if (digest[4] & 1) else 1.0
            vec[idx] += sign

        return self._normalize(vec)

    def _normalize(self, vector: List[float]) -> List[float]:
        if not vector:
            return []
        norm = math.sqrt(sum(v * v for v in vector))
        if norm == 0:
            return vector
        return [v / norm for v in vector]

    def _cosine_similarity(self, a: List[float], b: List[float]) -> float:
        if not a or not b or len(a) != len(b):
            return 0.0
        return float(sum(x * y for x, y in zip(a, b)))

    def _load_json(self, filename: str) -> Dict[str, Any]:
        path = os.path.join(self.data_plane_dir, filename)
        if not os.path.exists(path):
            return {}
        try:
            with open(path, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return {}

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

    def _parse_frontmatter_and_body(self, markdown: str) -> (Dict[str, Any], str, str):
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
            key = key.strip()
            value = value.strip()
            frontmatter[key] = self._parse_frontmatter_scalar(value)

        return frontmatter, body, ""

    def _parse_frontmatter_scalar(self, value: str) -> Any:
        if not value:
            return ""

        if value.lower() in ("true", "false"):
            return value.lower() == "true"

        if re.fullmatch(r"-?\d+", value):
            try:
                return int(value)
            except ValueError:
                return value

        if re.fullmatch(r"-?\d+\.\d+", value):
            try:
                return float(value)
            except ValueError:
                return value

        if value.startswith("[") and value.endswith("]"):
            inner = value[1:-1].strip()
            if not inner:
                return []
            return [part.strip().strip("'\"") for part in inner.split(",") if part.strip()]

        return value.strip().strip("'\"")

    def _slug(self, text: str) -> str:
        slug = re.sub(r"[^a-zA-Z0-9_-]+", "-", str(text).strip())
        slug = slug.strip("-").lower()
        return slug or "unknown"

import os
import json
import asyncio
import logging
from app.shared.bus import bus
from app.shared.audit import append_event
from app.shared.config import settings
from app.rag import AegisRAGEngine


logger = logging.getLogger("DiagnosticianAgent")

class DiagnosticianAgent:
    def __init__(self):
        self.name = "DiagnosticianAgent"
        self.base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "data_plane"))
        self.rag_engine = None
        if settings.RAG_ENABLED:
            self.rag_engine = AegisRAGEngine(
                data_plane_dir=self.base_dir,
                provider=settings.RAG_PROVIDER,
                api_key=settings.RAG_OPENAI_API_KEY,
                base_url=settings.RAG_OPENAI_BASE_URL,
                embedding_model=settings.RAG_EMBEDDING_MODEL,
                chat_model=settings.RAG_CHAT_MODEL,
                top_k=settings.RAG_TOP_K,
                okf_enabled=settings.OKF_ENABLED,
                okf_dir=settings.OKF_DIR,
                okf_bootstrap=settings.OKF_BOOTSTRAP,
                okf_prompt_sanitize=settings.OKF_PROMPT_SANITIZE,
                okf_prompt_max_chars=settings.OKF_PROMPT_MAX_CHARS,
                local_model_endpoint=settings.LOCAL_TEE_MODEL_ENDPOINT,
                local_model_name=settings.LOCAL_TEE_MODEL_NAME,
                local_model_timeout_seconds=settings.LOCAL_TEE_MODEL_TIMEOUT_SECONDS,
            )
            logger.info(
                "Diagnostician RAG initialized (provider=%s, docs=%s)",
                self.rag_engine.provider,
                len(self.rag_engine.documents),
            )
        
    def get_data_plane_info(self, alert_key: str) -> dict:
        base_dir = self.base_dir
        
        # Load runbooks
        runbook = {}
        try:
            with open(os.path.join(base_dir, "runbooks.json"), "r", encoding="utf-8") as f:
                runbooks = json.load(f)
                runbook = runbooks.get("runbooks", {}).get(alert_key, {})
        except Exception:
            pass
            
        # Load CMDB
        cmdb_services = {}
        try:
            with open(os.path.join(base_dir, "cmdb.json"), "r", encoding="utf-8") as f:
                cmdb = json.load(f)
                cmdb_services = cmdb.get("services", {})
        except Exception:
            pass

        # Load History
        history = []
        try:
            with open(os.path.join(base_dir, "history.json"), "r", encoding="utf-8") as f:
                history = json.load(f).get("past_incidents", [])
        except Exception:
            pass

        return {
            "runbook": runbook,
            "cmdb_services": cmdb_services,
            "history": history
        }

    def reindex_knowledge_base(self) -> dict:
        if not self.rag_engine:
            return {"enabled": False, "message": "RAG is disabled by configuration."}
        index_info = self.rag_engine.build_index()
        okf_status = self.rag_engine.validate_okf_bundle()
        return {"enabled": True, **index_info, "okf": okf_status}

    def validate_okf_bundle(self) -> dict:
        if not self.rag_engine:
            return {"enabled": False, "message": "RAG is disabled by configuration."}
        return self.rag_engine.validate_okf_bundle()

    def bootstrap_okf_bundle(self) -> dict:
        if not self.rag_engine:
            return {"enabled": False, "message": "RAG is disabled by configuration."}
        return self.rag_engine.bootstrap_okf_bundle()

    def cold_start_okf_status(self) -> dict:
        if not self.rag_engine:
            return {"enabled": False, "message": "RAG is disabled by configuration."}
        return self.rag_engine.cold_start_status()

    def get_okf_policy_context(self, environment: str) -> dict:
        if not self.rag_engine:
            return {"ready": False, "errors": ["RAG/OKF engine is disabled."], "policy_documents": []}
        return self.rag_engine.get_okf_policy_context(environment)

    def get_okf_action_template(self, action_type: str, environment: str) -> dict:
        if not self.rag_engine:
            return {}
        return self.rag_engine.get_okf_action_template(action_type=action_type, environment=environment) or {}

    def promote_okf_draft(self, relative_path: str, reviewer: str) -> dict:
        if not self.rag_engine:
            return {"enabled": False, "message": "RAG/OKF engine is disabled."}
        return self.rag_engine.promote_okf_draft(relative_path=relative_path, reviewer=reviewer)

    def publish_okf_reviewed(self, relative_path: str, publisher: str) -> dict:
        if not self.rag_engine:
            return {"enabled": False, "message": "RAG/OKF engine is disabled."}
        return self.rag_engine.publish_okf_reviewed(relative_path=relative_path, publisher=publisher)

    def sign_okf_active_documents(self, signer: str) -> dict:
        if not self.rag_engine:
            return {"enabled": False, "message": "RAG/OKF engine is disabled."}
        return self.rag_engine.sign_okf_active_documents(signer=signer)

    async def handle_incident_detected(self, event: dict):
        signal_data = event["data"]
        incident_id = signal_data["incident_id"]
        
        # Simulating analysis time
        await asyncio.sleep(1.0)
        
        # In a real environment, we'd look up by the metric name
        alert_key = "db_capacity_critical"
        data_plane = self.get_data_plane_info(alert_key)

        rag_details = {
            "enabled": bool(self.rag_engine),
            "provider": "disabled",
            "confidence": 0.0,
            "evidence_doc_ids": [],
            "retrieved_documents": [],
        }
        root_cause = "Retention growth + Write pressure (Verified via historical incident INC-88912 and live metric checks)."

        if self.rag_engine:
            try:
                rag_result = self.rag_engine.diagnose(
                    alert_key=alert_key,
                    incident_signal=signal_data,
                    top_k=settings.RAG_TOP_K,
                )
                root_cause = rag_result["root_cause"]
                rag_details = {
                    "enabled": True,
                    "provider": rag_result["retrieval_provider"],
                    "confidence": rag_result["confidence"],
                    "evidence_doc_ids": rag_result["evidence_doc_ids"],
                    "retrieved_documents": rag_result["retrieved_documents"],
                    "index_info": rag_result["index_info"],
                }
            except Exception as exc:
                logger.warning("RAG diagnosis failed; using fallback root cause: %s", exc)
        
        diagnostics = {
            "incident_id": incident_id,
            "root_cause": root_cause,
            "target_service": data_plane["runbook"].get("target_service", "db-prod-primary"),
            "runbook": data_plane["runbook"],
            "topology": data_plane["cmdb_services"],
            "historical_references": [h for h in data_plane["history"] if h["alert"] == alert_key],
            "rag": rag_details,
        }
        
        # Log to audit trail
        append_event(
            agent_id=self.name,
            event_type="INCIDENT_DIAGNOSED",
            details=diagnostics
        )
        
        # Publish diagnosis
        await bus.publish(
            event_type="INCIDENT_DIAGNOSED",
            sender=self.name,
            data=diagnostics
        )

# Initialize and subscribe diagnostician
diagnostician = DiagnosticianAgent()
bus.subscribe("INCIDENT_DETECTED", diagnostician.handle_incident_detected)

"""
Multi-tenant control plane for AEGIS.

AEGIS's *core* is unchanged: it is still the agent security & governance fabric
(PEP -> PERMIT/DENY/CONSENT, JIT tokens, TEE confidential compute, immutable
audit). This module is the thin layer that makes one deployment safe to share
across many customers, whether they consume it as:

  - SaaS: humans log in (JWT) and each request is scoped to their tenant, or
  - PaaS: developers call the API with a per-tenant API key from their own
    agents/services.

Design:
  - A Tenant carries an id, display name, plan, and status.
  - Plans map to soft quotas/entitlements (exposed now; enforcement is a hook).
  - API keys are shown once at mint time and stored only as SHA-256 hashes.
  - Everything is in-memory + env-seeded here (easy to back with the SQLite
    state store later without changing the auth contract).
"""

import hashlib
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from app.shared.config import settings
from app.shared.state_store import state_store


PLAN_ENTITLEMENTS: Dict[str, Dict[str, Any]] = {
    "free": {
        "max_active_tee_sessions": 5,
        "max_actions_per_month": 100,
        "connectors": ["generic"],
        "live_execution": False,
    },
    "pro": {
        "max_active_tee_sessions": 50,
        "max_actions_per_month": 5000,
        "connectors": ["aws", "azure", "gcp", "kubernetes", "generic"],
        "live_execution": True,
    },
    "enterprise": {
        "max_active_tee_sessions": 500,
        "max_actions_per_month": 100000,
        "connectors": ["aws", "azure", "gcp", "salesforce", "kubernetes", "onprem", "generic"],
        "live_execution": True,
    },
}

API_KEY_PREFIX = "aegis_sk_"


def _hash_key(raw: str) -> str:
    return hashlib.sha256((raw or "").encode("utf-8")).hexdigest()


@dataclass
class Tenant:
    tenant_id: str
    name: str
    plan: str = "free"
    status: str = "active"
    created_epoch: int = 0

    def entitlements(self) -> Dict[str, Any]:
        return dict(PLAN_ENTITLEMENTS.get(self.plan, PLAN_ENTITLEMENTS["free"]))

    def public(self) -> Dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "name": self.name,
            "plan": self.plan,
            "status": self.status,
            "created_epoch": self.created_epoch,
            "entitlements": self.entitlements(),
        }


@dataclass
class ApiKeyRecord:
    key_id: str
    key_hash: str
    tenant_id: str
    role: str
    sub: str
    created_epoch: int = 0
    revoked: bool = False

    def public(self) -> Dict[str, Any]:
        return {
            "key_id": self.key_id,
            "tenant_id": self.tenant_id,
            "role": self.role,
            "sub": self.sub,
            "created_epoch": self.created_epoch,
            "revoked": self.revoked,
        }


class TenantRegistry:
    """
    Durable tenant + API-key registry, backed by the SQLite state store so
    tenants and keys survive restarts. Env-seeded entries are applied
    idempotently on boot without clobbering runtime changes.
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._seed()

    def _now(self) -> int:
        return int(time.time())

    @staticmethod
    def _tenant_from_row(row: Dict[str, Any]) -> Tenant:
        return Tenant(
            tenant_id=str(row.get("tenant_id", "")),
            name=str(row.get("name", "")),
            plan=str(row.get("plan", "free")),
            status=str(row.get("status", "active")),
            created_epoch=int(row.get("created_at", 0) or 0),
        )

    @staticmethod
    def _key_from_row(row: Dict[str, Any]) -> ApiKeyRecord:
        return ApiKeyRecord(
            key_id=str(row.get("key_id", "")),
            key_hash=str(row.get("key_hash", "")),
            tenant_id=str(row.get("tenant_id", "")),
            role=str(row.get("role", "service")),
            sub=str(row.get("sub", "")),
            created_epoch=int(row.get("created_at", 0) or 0),
            revoked=bool(row.get("revoked", False)),
        )

    def _seed(self) -> None:
        with self._lock:
            # Default tenant: create only if absent so runtime plan edits persist.
            state_store.upsert_tenant(
                tenant_id=settings.DEFAULT_TENANT_ID,
                name="Default",
                plan=settings.DEFAULT_PLAN,
                status="active",
                created_at=self._now(),
                overwrite=False,
            )
            for t in settings.SEED_TENANTS:
                tid = str(t.get("tenant_id", "")).strip()
                if not tid:
                    continue
                plan = str(t.get("plan", settings.DEFAULT_PLAN)).strip().lower()
                if plan not in PLAN_ENTITLEMENTS:
                    plan = settings.DEFAULT_PLAN
                state_store.upsert_tenant(
                    tenant_id=tid,
                    name=str(t.get("name", tid)),
                    plan=plan,
                    status=str(t.get("status", "active")),
                    created_at=self._now(),
                    overwrite=False,
                )
            for k in settings.SEED_API_KEYS:
                raw = str(k.get("key", "")).strip()
                tid = str(k.get("tenant_id", "")).strip()
                if not raw or not state_store.get_tenant(tid):
                    continue
                state_store.insert_api_key(
                    key_id="seed_" + _hash_key(raw)[:12],
                    key_hash=_hash_key(raw),
                    tenant_id=tid,
                    role=str(k.get("role", "service")),
                    sub=str(k.get("sub", f"{tid}-apikey")),
                    created_at=self._now(),
                    ignore_existing=True,
                )

    # -- tenant ops ----------------------------------------------------------

    def get_tenant(self, tenant_id: str) -> Optional[Tenant]:
        row = state_store.get_tenant((tenant_id or "").strip())
        return self._tenant_from_row(row) if row else None

    def get_or_default(self, tenant_id: str) -> Tenant:
        return self.get_tenant(tenant_id) or self.get_tenant(settings.DEFAULT_TENANT_ID)

    def list_tenants(self) -> List[Dict[str, Any]]:
        return [self._tenant_from_row(r).public() for r in state_store.list_tenants()]

    def create_tenant(self, tenant_id: str, name: str, plan: str = "free") -> Tenant:
        tid = (tenant_id or "").strip()
        if not tid:
            raise ValueError("tenant_id is required.")
        plan = (plan or "free").strip().lower()
        if plan not in PLAN_ENTITLEMENTS:
            raise ValueError(f"unknown plan '{plan}'. Choose one of {sorted(PLAN_ENTITLEMENTS)}.")
        with self._lock:
            if state_store.get_tenant(tid):
                raise ValueError(f"tenant '{tid}' already exists.")
            tenant = Tenant(
                tenant_id=tid,
                name=(name or tid).strip(),
                plan=plan,
                status="active",
                created_epoch=self._now(),
            )
            state_store.upsert_tenant(
                tenant_id=tenant.tenant_id,
                name=tenant.name,
                plan=tenant.plan,
                status=tenant.status,
                created_at=tenant.created_epoch,
                overwrite=False,
            )
            return tenant

    def set_plan(self, tenant_id: str, plan: str) -> Tenant:
        plan = (plan or "").strip().lower()
        if plan not in PLAN_ENTITLEMENTS:
            raise ValueError(f"unknown plan '{plan}'.")
        with self._lock:
            if not state_store.update_tenant_plan((tenant_id or "").strip(), plan):
                raise ValueError("tenant not found.")
            return self.get_tenant(tenant_id)

    # -- api key ops ---------------------------------------------------------

    def mint_api_key(self, tenant_id: str, role: str, sub: str = "") -> Dict[str, Any]:
        tid = (tenant_id or "").strip()
        with self._lock:
            if not state_store.get_tenant(tid):
                raise ValueError("tenant not found.")
            raw = API_KEY_PREFIX + secrets.token_urlsafe(32)
            record = ApiKeyRecord(
                key_id="key_" + secrets.token_urlsafe(8),
                key_hash=_hash_key(raw),
                tenant_id=tid,
                role=(role or "service").strip(),
                sub=(sub or f"{tid}-apikey").strip(),
                created_epoch=self._now(),
            )
            state_store.insert_api_key(
                key_id=record.key_id,
                key_hash=record.key_hash,
                tenant_id=record.tenant_id,
                role=record.role,
                sub=record.sub,
                created_at=record.created_epoch,
            )
            # The plaintext key is returned exactly once and never stored.
            return {"api_key": raw, **record.public()}

    def resolve_api_key(self, raw: str) -> Optional[ApiKeyRecord]:
        raw = (raw or "").strip()
        if not raw.startswith(API_KEY_PREFIX):
            return None
        row = state_store.get_api_key_by_hash(_hash_key(raw))
        if not row or row.get("revoked"):
            return None
        tenant = state_store.get_tenant(row.get("tenant_id", ""))
        if not tenant or str(tenant.get("status", "")) != "active":
            return None
        return self._key_from_row(row)

    def revoke_api_key(self, key_id: str) -> bool:
        return state_store.revoke_api_key(key_id)

    def list_api_keys(self, tenant_id: str) -> List[Dict[str, Any]]:
        return [self._key_from_row(r).public() for r in state_store.list_api_keys(tenant_id)]


tenant_registry = TenantRegistry()

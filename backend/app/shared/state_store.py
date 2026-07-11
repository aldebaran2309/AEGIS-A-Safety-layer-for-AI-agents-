import hashlib
import json
import sqlite3
import threading
import time
from typing import Any, Dict, Optional

from app.shared.config import settings


class GovernanceStateStore:
    """Small durable store for consent/pending/replay state."""

    def __init__(self, db_path: str):
        self.db_path = db_path
        self._lock = threading.Lock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=5, isolation_level=None)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS pending_proposals (
                    consent_key TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL DEFAULT 'default',
                    action_hash TEXT NOT NULL,
                    incident_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    action_name TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS consents (
                    consent_key TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL DEFAULT 'default',
                    action_hash TEXT NOT NULL,
                    incident_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    approver TEXT NOT NULL,
                    approved INTEGER NOT NULL,
                    timestamp TEXT NOT NULL,
                    signature TEXT NOT NULL,
                    consumed INTEGER NOT NULL DEFAULT 0,
                    created_at INTEGER NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS used_jit_tokens (
                    token_digest TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL DEFAULT 'default',
                    action_hash TEXT NOT NULL,
                    incident_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    used_at INTEGER NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS used_tee_nonces (
                    nonce_digest TEXT PRIMARY KEY,
                    provider TEXT NOT NULL,
                    measurement TEXT NOT NULL,
                    used_at INTEGER NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS tee_measurement_baselines (
                    provider TEXT PRIMARY KEY,
                    measurement TEXT NOT NULL,
                    attestation_sha256 TEXT NOT NULL,
                    signer TEXT NOT NULL DEFAULT '',
                    updated_at INTEGER NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS tee_attestation_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    provider TEXT NOT NULL,
                    measurement TEXT NOT NULL,
                    attestation_sha256 TEXT NOT NULL,
                    verified INTEGER NOT NULL,
                    reason TEXT NOT NULL,
                    checked_at INTEGER NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS tenants (
                    tenant_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    plan TEXT NOT NULL DEFAULT 'free',
                    status TEXT NOT NULL DEFAULT 'active',
                    created_at INTEGER NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS api_keys (
                    key_id TEXT PRIMARY KEY,
                    key_hash TEXT NOT NULL UNIQUE,
                    tenant_id TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'service',
                    sub TEXT NOT NULL DEFAULT '',
                    created_at INTEGER NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0
                )
                """
            )
            self._ensure_column(conn, "pending_proposals", "tenant_id", "TEXT NOT NULL DEFAULT 'default'")
            self._ensure_column(conn, "consents", "tenant_id", "TEXT NOT NULL DEFAULT 'default'")
            self._ensure_column(conn, "used_jit_tokens", "tenant_id", "TEXT NOT NULL DEFAULT 'default'")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_pending_expires ON pending_proposals(expires_at)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_consents_action ON consents(action_hash)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_jit_used_at ON used_jit_tokens(used_at)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_pending_tenant ON pending_proposals(tenant_id)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_consents_tenant ON consents(tenant_id)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_jit_tenant ON used_jit_tokens(tenant_id)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_tee_nonce_used_at ON used_tee_nonces(used_at)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_tee_att_checked ON tee_attestation_events(checked_at)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_api_keys_tenant ON api_keys(tenant_id)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_api_keys_hash ON api_keys(key_hash)")

    @staticmethod
    def _ensure_column(conn: sqlite3.Connection, table: str, column: str, definition: str) -> None:
        rows = conn.execute(f"PRAGMA table_info({table})").fetchall()
        existing = {str(row[1]).strip().lower() for row in rows}
        if column.strip().lower() in existing:
            return
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")

    @staticmethod
    def consent_key(action_hash: str, incident_id: str, action_id: str, tenant_id: str = "default") -> str:
        canonical = json.dumps(
            {
                "tenant_id": tenant_id or settings.DEFAULT_TENANT_ID,
                "action_hash": action_hash,
                "incident_id": incident_id,
                "action_id": action_id,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def cleanup_expired_pending(self, now_epoch: Optional[int] = None) -> None:
        now = int(now_epoch or time.time())
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM pending_proposals WHERE expires_at <= ?", (now,))

    def register_pending(
        self,
        *,
        tenant_id: str,
        action_hash: str,
        incident_id: str,
        action_id: str,
        action_name: str,
        created_at: int,
        expires_at: int,
    ) -> Dict[str, Any]:
        tenant = tenant_id or settings.DEFAULT_TENANT_ID
        key = self.consent_key(action_hash, incident_id, action_id, tenant_id=tenant)
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO pending_proposals
                (consent_key, tenant_id, action_hash, incident_id, action_id, action_name, created_at, expires_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (key, tenant, action_hash, incident_id, action_id, action_name, created_at, expires_at),
            )
        return {
            "consent_key": key,
            "tenant_id": tenant,
            "action_hash": action_hash,
            "incident_id": incident_id,
            "action_id": action_id,
            "action_name": action_name,
            "created_at": created_at,
            "expires_at": expires_at,
        }

    def get_pending(
        self,
        *,
        action_hash: str,
        incident_id: str,
        action_id: str,
        tenant_id: str = "default",
    ) -> Optional[Dict[str, Any]]:
        self.cleanup_expired_pending()
        tenant = tenant_id or settings.DEFAULT_TENANT_ID
        key = self.consent_key(action_hash, incident_id, action_id, tenant_id=tenant)
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM pending_proposals WHERE consent_key = ? AND tenant_id = ?",
                (key, tenant),
            ).fetchone()
        return dict(row) if row else None

    def consume_pending(
        self,
        *,
        action_hash: str,
        incident_id: str,
        action_id: str,
        tenant_id: str = "default",
    ) -> None:
        tenant = tenant_id or settings.DEFAULT_TENANT_ID
        key = self.consent_key(action_hash, incident_id, action_id, tenant_id=tenant)
        with self._lock, self._connect() as conn:
            conn.execute(
                "DELETE FROM pending_proposals WHERE consent_key = ? AND tenant_id = ?",
                (key, tenant),
            )

    def record_consent(
        self,
        *,
        tenant_id: str,
        action_hash: str,
        incident_id: str,
        action_id: str,
        approver: str,
        approved: bool,
        timestamp: str,
        signature: str,
    ) -> Dict[str, Any]:
        tenant = tenant_id or settings.DEFAULT_TENANT_ID
        key = self.consent_key(action_hash, incident_id, action_id, tenant_id=tenant)
        now = int(time.time())
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO consents
                (consent_key, tenant_id, action_hash, incident_id, action_id, approver, approved, timestamp, signature, consumed, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
                """,
                (
                    key,
                    tenant,
                    action_hash,
                    incident_id,
                    action_id,
                    approver,
                    int(approved),
                    timestamp,
                    signature,
                    now,
                ),
            )
        return {
            "consent_key": key,
            "tenant_id": tenant,
            "action_hash": action_hash,
            "incident_id": incident_id,
            "action_id": action_id,
            "approver": approver,
            "approved": bool(approved),
            "timestamp": timestamp,
            "signature": signature,
            "consumed": False,
        }

    def get_consent(
        self,
        *,
        action_hash: str,
        incident_id: str,
        action_id: str,
        tenant_id: str = "default",
    ) -> Optional[Dict[str, Any]]:
        tenant = tenant_id or settings.DEFAULT_TENANT_ID
        key = self.consent_key(action_hash, incident_id, action_id, tenant_id=tenant)
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM consents WHERE consent_key = ? AND tenant_id = ?",
                (key, tenant),
            ).fetchone()
        if not row:
            return None
        data = dict(row)
        data["approved"] = bool(data.get("approved", 0))
        data["consumed"] = bool(data.get("consumed", 0))
        return data

    def consume_consent(
        self,
        *,
        action_hash: str,
        incident_id: str,
        action_id: str,
        tenant_id: str = "default",
    ) -> None:
        tenant = tenant_id or settings.DEFAULT_TENANT_ID
        key = self.consent_key(action_hash, incident_id, action_id, tenant_id=tenant)
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE consents SET consumed = 1 WHERE consent_key = ? AND tenant_id = ?",
                (key, tenant),
            )

    def token_digest_used(self, token_digest: str) -> bool:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT token_digest FROM used_jit_tokens WHERE token_digest = ?",
                (token_digest,),
            ).fetchone()
        return bool(row)

    def mark_token_digest_used(
        self,
        *,
        token_digest: str,
        action_hash: str,
        incident_id: str,
        action_id: str,
        tenant_id: str = "default",
    ) -> bool:
        now = int(time.time())
        tenant = tenant_id or settings.DEFAULT_TENANT_ID
        with self._lock, self._connect() as conn:
            try:
                conn.execute(
                    """
                    INSERT INTO used_jit_tokens
                    (token_digest, tenant_id, action_hash, incident_id, action_id, used_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (token_digest, tenant, action_hash, incident_id, action_id, now),
                )
                return True
            except sqlite3.IntegrityError:
                return False

    def tee_nonce_used(self, nonce_digest: str) -> bool:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT nonce_digest FROM used_tee_nonces WHERE nonce_digest = ?",
                (nonce_digest,),
            ).fetchone()
        return bool(row)

    def mark_tee_nonce_used(self, *, nonce_digest: str, provider: str, measurement: str) -> bool:
        now = int(time.time())
        with self._lock, self._connect() as conn:
            try:
                conn.execute(
                    """
                    INSERT INTO used_tee_nonces
                    (nonce_digest, provider, measurement, used_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    (nonce_digest, provider, measurement, now),
                )
                return True
            except sqlite3.IntegrityError:
                return False

    def get_tee_measurement_baseline(self, provider: str) -> Optional[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT provider, measurement, attestation_sha256, signer, updated_at
                FROM tee_measurement_baselines
                WHERE provider = ?
                """,
                (provider,),
            ).fetchone()
        return dict(row) if row else None

    def upsert_tee_measurement_baseline(
        self,
        *,
        provider: str,
        measurement: str,
        attestation_sha256: str,
        signer: str = "",
    ) -> None:
        now = int(time.time())
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO tee_measurement_baselines
                (provider, measurement, attestation_sha256, signer, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(provider) DO UPDATE SET
                    measurement=excluded.measurement,
                    attestation_sha256=excluded.attestation_sha256,
                    signer=excluded.signer,
                    updated_at=excluded.updated_at
                """,
                (provider, measurement, attestation_sha256, signer, now),
            )

    def append_tee_attestation_event(
        self,
        *,
        provider: str,
        measurement: str,
        attestation_sha256: str,
        verified: bool,
        reason: str,
    ) -> None:
        now = int(time.time())
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO tee_attestation_events
                (provider, measurement, attestation_sha256, verified, reason, checked_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (provider, measurement, attestation_sha256, int(verified), reason, now),
            )

    # --- Tenants (multi-tenant control plane) ------------------------------

    def upsert_tenant(
        self,
        *,
        tenant_id: str,
        name: str,
        plan: str,
        status: str,
        created_at: int,
        overwrite: bool = True,
    ) -> None:
        """
        Insert or update a tenant. With overwrite=False the row is created only
        if absent (used for idempotent seeding so runtime plan changes survive
        restarts).
        """
        conflict = (
            """
                ON CONFLICT(tenant_id) DO UPDATE SET
                    name=excluded.name,
                    plan=excluded.plan,
                    status=excluded.status
            """
            if overwrite
            else " ON CONFLICT(tenant_id) DO NOTHING"
        )
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO tenants (tenant_id, name, plan, status, created_at)
                VALUES (?, ?, ?, ?, ?)
                """
                + conflict,
                (tenant_id, name, plan, status, created_at),
            )

    def get_tenant(self, tenant_id: str) -> Optional[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM tenants WHERE tenant_id = ?", ((tenant_id or "").strip(),)
            ).fetchone()
        return dict(row) if row else None

    def list_tenants(self) -> list[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM tenants ORDER BY created_at ASC").fetchall()
        return [dict(r) for r in rows]

    def update_tenant_plan(self, tenant_id: str, plan: str) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "UPDATE tenants SET plan = ? WHERE tenant_id = ?",
                (plan, (tenant_id or "").strip()),
            )
            return cur.rowcount > 0

    # --- API keys (PaaS machine access) ------------------------------------

    def insert_api_key(
        self,
        *,
        key_id: str,
        key_hash: str,
        tenant_id: str,
        role: str,
        sub: str,
        created_at: int,
        ignore_existing: bool = False,
    ) -> bool:
        verb = "INSERT OR IGNORE INTO" if ignore_existing else "INSERT INTO"
        with self._lock, self._connect() as conn:
            try:
                cur = conn.execute(
                    verb
                    + """ api_keys (key_id, key_hash, tenant_id, role, sub, created_at, revoked)
                        VALUES (?, ?, ?, ?, ?, ?, 0)""",
                    (key_id, key_hash, tenant_id, role, sub, created_at),
                )
                return cur.rowcount > 0
            except sqlite3.IntegrityError:
                return False

    def get_api_key_by_hash(self, key_hash: str) -> Optional[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM api_keys WHERE key_hash = ?", (key_hash,)
            ).fetchone()
        if not row:
            return None
        data = dict(row)
        data["revoked"] = bool(data.get("revoked", 0))
        return data

    def list_api_keys(self, tenant_id: str) -> list[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM api_keys WHERE tenant_id = ? ORDER BY created_at ASC",
                ((tenant_id or "").strip(),),
            ).fetchall()
        result = []
        for r in rows:
            d = dict(r)
            d["revoked"] = bool(d.get("revoked", 0))
            result.append(d)
        return result

    def revoke_api_key(self, key_id: str) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "UPDATE api_keys SET revoked = 1 WHERE key_id = ?", (key_id,)
            )
            return cur.rowcount > 0


state_store = GovernanceStateStore(settings.STATE_DB_PATH)

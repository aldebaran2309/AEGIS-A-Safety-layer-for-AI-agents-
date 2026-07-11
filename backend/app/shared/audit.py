import os
import json
import datetime
import hashlib
from typing import Any, Dict, Optional, List

from app.shared.crypto import audit_field_crypto

AUDIT_LOG_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "audit.log"))
# External-anchor seam: chain heads are periodically sealed here.
# In production this anchor record is mirrored to a WORM store
# (S3 Object Lock / QLDB / a transparency log) so the chain cannot be
# silently rewritten even by someone with write access to audit.log.
AUDIT_ANCHOR_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "audit.anchor"))
SENSITIVE_KEYS = {
    "token",
    "authorization",
    "password",
    "secret",
    "api_key",
    "client_secret",
    "signature",
    "jwt",
    "cookie",
    "private_key",
    "ssn",
    "pan",
    "account_number",
}


def _hash_value(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, default=str).encode("utf-8")).hexdigest()


def _is_sensitive_key(key: str) -> bool:
    lowered = (key or "").strip().lower()
    if lowered in SENSITIVE_KEYS:
        return True
    for token in ("token", "secret", "password", "credential", "signature", "key"):
        if token in lowered:
            return True
    return False


def _sanitize_details(data: Any, parent_key: str = "") -> Any:
    if isinstance(data, dict):
        clean = {}
        for raw_key, value in data.items():
            key = str(raw_key)
            lower = key.strip().lower()
            if lower == "commands" and isinstance(value, list):
                clean[key] = [
                    {"redacted": True, "command_hash": _hash_value(item)}
                    for item in value
                ]
                continue
            if _is_sensitive_key(key):
                try:
                    encrypted, payload = audit_field_crypto.encrypt_value(value)
                    if encrypted:
                        clean[key] = payload
                    else:
                        clean[key] = "[REDACTED]"
                except Exception:
                    clean[key] = "[REDACTED]"
                continue
            clean[key] = _sanitize_details(value, parent_key=lower)
        return clean
    if isinstance(data, list):
        return [_sanitize_details(v, parent_key=parent_key) for v in data]
    return data

def get_last_entry() -> Optional[Dict]:
    if not os.path.exists(AUDIT_LOG_PATH):
        return None
    try:
        with open(AUDIT_LOG_PATH, "r", encoding="utf-8") as f:
            lines = f.readlines()
            if not lines:
                return None
            # Find last non-empty line
            for line in reversed(lines):
                if line.strip():
                    return json.loads(line.strip())
    except Exception:
        pass
    return None

def compute_hash(block: Dict) -> str:
    # Serialize block with sorted keys to ensure deterministic hash
    block_string = json.dumps(block, sort_keys=True)
    return hashlib.sha256(block_string.encode('utf-8')).hexdigest()

def append_event(agent_id: str, event_type: str, details: dict, action_hash: Optional[str] = None) -> Dict:
    last_entry = get_last_entry()
    prev_hash = last_entry.get("hash", "0" * 64) if last_entry else "0" * 64
    index = (last_entry.get("index", 0) + 1) if last_entry else 1

    timestamp = datetime.datetime.utcnow().isoformat() + "Z"
    
    # Construct block contents (excluding the current hash)
    try:
        safe_details = _sanitize_details(details or {})
    except Exception:
        safe_details = {"sanitization_error": "details redaction failed", "details_hash": _hash_value(details or {})}

    block_data = {
        "index": index,
        "timestamp": timestamp,
        "agent_id": agent_id,
        "event_type": event_type,
        "details": safe_details,
        "action_hash": action_hash or "",
        "prev_hash": prev_hash
    }
    
    # Generate this block's hash
    block_hash = compute_hash(block_data)
    block_data["hash"] = block_hash

    # Append-only write. os.O_APPEND makes every write atomically seek to EOF,
    # so concurrent writers cannot interleave/overwrite prior records.
    # (True immutability requires an OS/WORM-level guarantee in production:
    #  POSIX `chattr +a`, or an append-only object store. This is the seam.)
    line = (json.dumps(block_data) + "\n").encode("utf-8")
    fd = os.open(AUDIT_LOG_PATH, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.write(fd, line)
        os.fsync(fd)  # durability: survive crash before the next event
    finally:
        os.close(fd)

    return block_data


def get_chain_head() -> Optional[Dict]:
    """Return {index, hash} of the current chain tip, or None if empty."""
    last = get_last_entry()
    if not last:
        return None
    return {"index": last.get("index"), "hash": last.get("hash")}


def seal_chain(external_receipt: Optional[str] = None) -> Optional[Dict]:
    """
    Anchor the current chain head to the append-only anchor file.

    This is the external-anchoring seam: in production `external_receipt`
    would be the id/etag returned by an immutable store (e.g. S3 Object Lock
    PutObject, QLDB digest, or an RFC 3161 timestamp). Sealing lets you later
    prove the chain was not rewritten *after* a known point in time.
    """
    head = get_chain_head()
    if not head:
        return None
    anchor = {
        "sealed_at": datetime.datetime.utcnow().isoformat() + "Z",
        "head_index": head["index"],
        "head_hash": head["hash"],
        "external_receipt": external_receipt or "",
    }
    line = (json.dumps(anchor) + "\n").encode("utf-8")
    fd = os.open(AUDIT_ANCHOR_PATH, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.write(fd, line)
        os.fsync(fd)
    finally:
        os.close(fd)
    return anchor


def _load_anchors() -> List[Dict]:
    if not os.path.exists(AUDIT_ANCHOR_PATH):
        return []
    anchors = []
    try:
        with open(AUDIT_ANCHOR_PATH, "r", encoding="utf-8") as f:
            for raw in f:
                if raw.strip():
                    anchors.append(json.loads(raw.strip()))
    except Exception:
        return []
    return anchors


def verify_against_anchors() -> bool:
    """
    Tamper detection that survives a full-file rewrite: every sealed anchor
    must still match the hash at that index in the current log. If someone
    rewrote history to forge a consistent chain, the old anchored head hashes
    will no longer be present -> returns False.
    """
    anchors = _load_anchors()
    if not anchors:
        return True
    if not os.path.exists(AUDIT_LOG_PATH):
        return False
    by_index: Dict[int, str] = {}
    try:
        with open(AUDIT_LOG_PATH, "r", encoding="utf-8") as f:
            for raw in f:
                if raw.strip():
                    block = json.loads(raw.strip())
                    by_index[block.get("index")] = block.get("hash")
    except Exception:
        return False
    for anchor in anchors:
        idx = anchor.get("head_index")
        if by_index.get(idx) != anchor.get("head_hash"):
            return False
    return True

def verify_audit_trail() -> bool:
    """Verifies that the entire audit trail is untampered."""
    if not os.path.exists(AUDIT_LOG_PATH):
        return True
    
    try:
        with open(AUDIT_LOG_PATH, "r", encoding="utf-8") as f:
            lines = [line.strip() for line in f.readlines() if line.strip()]
            
        expected_prev_hash = "0" * 64
        for i, line in enumerate(lines):
            block = json.loads(line)
            current_hash = block.get("hash")
            
            # Reconstruct the block for hashing
            block_data = {
                "index": block.get("index"),
                "timestamp": block.get("timestamp"),
                "agent_id": block.get("agent_id"),
                "event_type": block.get("event_type"),
                "details": block.get("details"),
                "action_hash": block.get("action_hash"),
                "prev_hash": block.get("prev_hash")
            }
            
            # Check linkage
            if block_data["prev_hash"] != expected_prev_hash:
                return False
            
            # Check self-hash
            if compute_hash(block_data) != current_hash:
                return False
                
            expected_prev_hash = current_hash
        return True
    except Exception:
        return False

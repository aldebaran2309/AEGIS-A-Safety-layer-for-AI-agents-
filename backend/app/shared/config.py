"""
Central configuration & secret loading for AEGIS.

P0 SECURITY FIX (#2 - Externalize secrets):
  - No signing key is ever hardcoded in source.
  - Secrets are read from the environment (which in real deployments is
    populated by a secret manager: Vault / AWS KMS+SSM / GCP Secret Manager).
  - In production the process REFUSES TO START if secrets are missing
    (fail-closed at boot).
  - In development, ephemeral random secrets are generated in-memory only,
    so demos still run but tokens never survive a restart and nothing
    secret is ever written to disk or committed.
"""
import json
import os
import secrets
import logging

logger = logging.getLogger("AEGIS_Config")


def _parse_dotenv_line(raw_line: str):
    """
    Parse one dotenv line into (key, value).
    Supports:
      - comments and blank lines
      - optional `export` prefix
      - quoted or unquoted values
      - inline comments for unquoted values
    """
    line = (raw_line or "").strip()
    if not line or line.startswith("#"):
        return None
    if line.startswith("export "):
        line = line[len("export "):].strip()
    if "=" not in line:
        return None
    key, value = line.split("=", 1)
    key = key.strip()
    value = value.strip()
    if not key:
        return None

    # Quoted values keep everything inside the quotes.
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        value = value[1:-1]
        return key, value

    # Unquoted values: drop inline comments (` # ...`).
    hash_index = value.find(" #")
    if hash_index >= 0:
        value = value[:hash_index].rstrip()
    return key, value


def _load_dotenv_files() -> list[str]:
    """
    Load dotenv files into process env WITHOUT overriding already-exported vars.

    Search order:
      1) AEGIS_ENV_FILE (if provided)
      2) backend/.env
      3) repo-root/.env
    """
    shared_dir = os.path.dirname(__file__)
    backend_dir = os.path.abspath(os.path.join(shared_dir, "..", ".."))
    repo_root = os.path.abspath(os.path.join(backend_dir, ".."))

    candidates = []
    explicit = (os.getenv("AEGIS_ENV_FILE") or "").strip()
    if explicit:
        candidates.append(os.path.abspath(explicit))
    candidates.append(os.path.join(backend_dir, ".env"))
    candidates.append(os.path.join(repo_root, ".env"))

    loaded = []
    seen = set()
    for path in candidates:
        if not path or path in seen or not os.path.exists(path):
            continue
        seen.add(path)
        try:
            with open(path, "r", encoding="utf-8") as fh:
                for raw_line in fh:
                    parsed = _parse_dotenv_line(raw_line)
                    if not parsed:
                        continue
                    key, value = parsed
                    os.environ.setdefault(key, value)
            loaded.append(path)
        except Exception as exc:
            logger.warning("Unable to load dotenv file '%s': %s", path, exc)
    return loaded


_LOADED_DOTENV_FILES = _load_dotenv_files()
if _LOADED_DOTENV_FILES:
    logger.info("Loaded env vars from: %s", ", ".join(_LOADED_DOTENV_FILES))


def _get_bool(name: str, default: bool = False) -> bool:
    val = os.getenv(name)
    if val is None:
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


def _get_csv_list(name: str, default: str = "") -> list[str]:
    raw = os.getenv(name, default or "")
    return [item.strip() for item in raw.split(",") if item and item.strip()]


class Settings:
    def __init__(self) -> None:
        self.ENV = os.getenv("AEGIS_ENV", "development").strip().lower()
        self.IS_PRODUCTION = self.ENV in ("production", "prod")

        # --- Secrets: MUST be injected by a secret manager in production ---
        self.JWT_SECRET = os.getenv("AEGIS_JWT_SECRET")   # signs human/agent access tokens
        self.JIT_SECRET = os.getenv("AEGIS_JIT_SECRET")   # signs short-lived JIT execution tokens

        if self.IS_PRODUCTION:
            missing = [
                name for name, val in (
                    ("AEGIS_JWT_SECRET", self.JWT_SECRET),
                    ("AEGIS_JIT_SECRET", self.JIT_SECRET),
                ) if not val
            ]
            if missing:
                # Fail-closed: never run prod with weak/absent crypto material.
                raise RuntimeError(
                    "Refusing to start in production without secrets: "
                    f"{', '.join(missing)}. Inject them via your secret "
                    "manager (Vault / KMS / SSM); do not hardcode."
                )
        else:
            # Dev convenience only. Generated in memory, never persisted.
            if not self.JWT_SECRET:
                self.JWT_SECRET = secrets.token_urlsafe(48)
                logger.warning(
                    "AEGIS_JWT_SECRET not set: generated an EPHEMERAL dev secret. "
                    "All tokens become invalid on restart."
                )
            if not self.JIT_SECRET:
                self.JIT_SECRET = secrets.token_urlsafe(48)
                logger.warning(
                    "AEGIS_JIT_SECRET not set: generated an EPHEMERAL dev secret."
                )

        # --- Token policy ---
        self.JWT_ISSUER = os.getenv("AEGIS_JWT_ISSUER", "aegis-governance")
        self.JWT_AUDIENCE = os.getenv("AEGIS_JWT_AUDIENCE", "aegis-api")
        self.ACCESS_TOKEN_TTL = int(os.getenv("AEGIS_ACCESS_TOKEN_TTL", "900"))  # 15 min
        self.JIT_TOKEN_TTL = int(os.getenv("AEGIS_JIT_TOKEN_TTL", "300"))        # 5 min
        self.WS_TICKET_TTL = int(os.getenv("AEGIS_WS_TICKET_TTL", "30"))         # 30 sec

        # --- CORS: default-deny. Explicit allowlist only (never "*"). ---
        origins = os.getenv("AEGIS_ALLOWED_ORIGINS")
        if origins:
            self.ALLOWED_ORIGINS = [o.strip() for o in origins.split(",") if o.strip()]
        else:
            self.ALLOWED_ORIGINS = [
                "http://localhost:5173",
                "http://127.0.0.1:5173",
                "http://localhost:4173",
                "http://127.0.0.1:4173",
            ]

        # --- Dev login seam (replace with OIDC/SSO in prod) ---
        # Disabled by default in production unless explicitly turned on.
        self.ENABLE_DEV_LOGIN = _get_bool(
            "AEGIS_ENABLE_DEV_LOGIN", default=not self.IS_PRODUCTION
        )

        # Bootstrap identities for dev-login: "user:role,user2:role2"
        dev_users = os.getenv("AEGIS_DEV_USERS")
        self.DEV_USERS = {}
        if dev_users:
            for pair in dev_users.split(","):
                if ":" in pair:
                    u, r = pair.split(":", 1)
                    self.DEV_USERS[u.strip()] = r.strip()
        if not self.DEV_USERS:
            self.DEV_USERS = {
                "sre-lead@aegis.local": "CAB_or_SRE_Lead",
                "observer-svc@aegis.local": "service",
            }

        # --- Audit hardening ---
        # When True, the audit log is NEVER wiped on startup and chain heads
        # are anchored to a separate append-only file (external-anchor seam).
        self.AUDIT_ANCHOR_ENABLED = _get_bool("AEGIS_AUDIT_ANCHOR_ENABLED", default=True)
        # Fail closed on tamper signals in production by default.
        self.FAIL_CLOSED_ON_AUDIT_TAMPER = _get_bool(
            "AEGIS_FAIL_CLOSED_ON_AUDIT_TAMPER", default=self.IS_PRODUCTION
        )
        # Encrypt sensitive values in audit details (field-level).
        self.AUDIT_FIELD_ENCRYPTION_ENABLED = _get_bool(
            "AEGIS_AUDIT_FIELD_ENCRYPTION_ENABLED", default=self.IS_PRODUCTION
        )
        self.AUDIT_FIELD_ENCRYPTION_KEY_ID = os.getenv(
            "AEGIS_AUDIT_FIELD_ENCRYPTION_KEY_ID", "aegis-audit-k1"
        ).strip() or "aegis-audit-k1"
        self.AUDIT_FIELD_ENCRYPTION_KEY_B64 = os.getenv(
            "AEGIS_AUDIT_FIELD_ENCRYPTION_KEY_B64", ""
        ).strip()
        self.AUDIT_FIELD_ENCRYPTION_REQUIRE_KEY = _get_bool(
            "AEGIS_AUDIT_FIELD_ENCRYPTION_REQUIRE_KEY",
            default=self.IS_PRODUCTION and self.AUDIT_FIELD_ENCRYPTION_ENABLED,
        )
        if (
            self.AUDIT_FIELD_ENCRYPTION_ENABLED
            and self.AUDIT_FIELD_ENCRYPTION_REQUIRE_KEY
            and not self.AUDIT_FIELD_ENCRYPTION_KEY_B64
        ):
            raise RuntimeError(
                "Refusing to start: audit field encryption is enabled but "
                "AEGIS_AUDIT_FIELD_ENCRYPTION_KEY_B64 is missing."
            )

        # --- Connector execution mode (security agent adapters) ---
        # stub      -> validate routing and command shape only (no external API calls)
        # live      -> executes cloud CLI/API actions through adapters (opt-in gated)
        self.CONNECTOR_MODE = os.getenv("AEGIS_CONNECTOR_MODE", "stub").strip().lower() or "stub"
        self.ENABLE_LIVE_EXECUTION = _get_bool("AEGIS_ENABLE_LIVE_EXECUTION", default=False)
        self.LIVE_EXECUTION_TIMEOUT_SECONDS = int(os.getenv("AEGIS_LIVE_EXECUTION_TIMEOUT_SECONDS", "60"))
        self.LIVE_OUTPUT_MAX_CHARS = int(os.getenv("AEGIS_LIVE_OUTPUT_MAX_CHARS", "600"))
        self.LIVE_COMMAND_MAX_CHARS = int(os.getenv("AEGIS_LIVE_COMMAND_MAX_CHARS", "2048"))
        self.AWS_LIVE_BINARIES = _get_csv_list("AEGIS_AWS_LIVE_BINARIES", default="aws")
        self.AZURE_LIVE_BINARIES = _get_csv_list("AEGIS_AZURE_LIVE_BINARIES", default="az")
        self.GCP_LIVE_BINARIES = _get_csv_list("AEGIS_GCP_LIVE_BINARIES", default="gcloud")
        self.SALESFORCE_LIVE_BINARIES = _get_csv_list("AEGIS_SALESFORCE_LIVE_BINARIES", default="sf,sfdx")
        self.BLOCK_GENERIC_PROVIDER_IN_PRODUCTION = _get_bool(
            "AEGIS_BLOCK_GENERIC_PROVIDER_IN_PRODUCTION", default=False
        )
        self.APPROVED_CONNECTOR_PROVIDERS = _get_csv_list(
            "AEGIS_APPROVED_CONNECTOR_PROVIDERS",
            default="aws,azure,gcp,salesforce,kubernetes,onprem,generic",
        )

        # --- Tenant + data-boundary guardrails ---
        self.DEFAULT_TENANT_ID = os.getenv("AEGIS_DEFAULT_TENANT_ID", "default").strip() or "default"
        self.DEFAULT_ORG_ID = os.getenv("AEGIS_DEFAULT_ORG_ID", "").strip()
        self.DEFAULT_REGION = os.getenv("AEGIS_DEFAULT_REGION", "").strip()
        self.ENFORCE_DATA_BOUNDARY = _get_bool(
            "AEGIS_ENFORCE_DATA_BOUNDARY", default=self.IS_PRODUCTION
        )
        self.ENFORCE_DATA_BOUNDARY_NON_PROD = _get_bool(
            "AEGIS_ENFORCE_DATA_BOUNDARY_NON_PROD", default=False
        )
        self.RESTRICTED_DATA_CLASSES = _get_csv_list(
            "AEGIS_RESTRICTED_DATA_CLASSES",
            default="restricted,pii,phi,pci,confidential",
        )
        self.CROSS_REGION_RESTRICTED_MODE = os.getenv(
            "AEGIS_CROSS_REGION_RESTRICTED_MODE", "deny"
        ).strip().lower() or "deny"  # deny | consent
        self.ALLOWED_DESTINATION_ORGS = _get_csv_list("AEGIS_ALLOWED_DESTINATION_ORGS", default="")
        self.ALLOWED_DESTINATION_REGIONS = _get_csv_list("AEGIS_ALLOWED_DESTINATION_REGIONS", default="")

        # Cloud/provider identity allowlists for bank-grade containment.
        self.AWS_ALLOWED_ACCOUNT_IDS = _get_csv_list("AEGIS_AWS_ALLOWED_ACCOUNT_IDS", default="")
        self.AWS_ALLOWED_ROLE_ARNS = _get_csv_list("AEGIS_AWS_ALLOWED_ROLE_ARNS", default="")
        self.AZURE_ALLOWED_TENANT_IDS = _get_csv_list("AEGIS_AZURE_ALLOWED_TENANT_IDS", default="")
        self.AZURE_ALLOWED_SUBSCRIPTION_IDS = _get_csv_list(
            "AEGIS_AZURE_ALLOWED_SUBSCRIPTION_IDS", default=""
        )
        self.GCP_ALLOWED_ORG_IDS = _get_csv_list("AEGIS_GCP_ALLOWED_ORG_IDS", default="")
        self.GCP_ALLOWED_PROJECT_IDS = _get_csv_list("AEGIS_GCP_ALLOWED_PROJECT_IDS", default="")
        self.SALESFORCE_ALLOWED_ORG_IDS = _get_csv_list("AEGIS_SALESFORCE_ALLOWED_ORG_IDS", default="")

        # --- Multi-tenant readiness (SaaS + PaaS control plane) ---
        # AEGIS stays a single-tenant deployment by default (DEFAULT_TENANT_ID),
        # but callers can be scoped to a tenant via JWT claims or API keys so the
        # same deployment can serve many SaaS/PaaS customers with isolation.
        self.DEFAULT_PLAN = os.getenv("AEGIS_DEFAULT_PLAN", "free").strip().lower() or "free"
        # Role that may administer the control plane (provision tenants, mint keys).
        self.CONTROL_PLANE_ADMIN_ROLE = os.getenv(
            "AEGIS_CONTROL_PLANE_ADMIN_ROLE", "CAB_or_SRE_Lead"
        ).strip() or "CAB_or_SRE_Lead"
        # Seed tenants: JSON list e.g. [{"tenant_id":"acme","name":"Acme","plan":"pro"}]
        self.SEED_TENANTS = []
        raw_tenants = os.getenv("AEGIS_TENANTS", "").strip()
        if raw_tenants:
            try:
                parsed = json.loads(raw_tenants)
                if isinstance(parsed, list):
                    self.SEED_TENANTS = [t for t in parsed if isinstance(t, dict)]
            except Exception:
                logger.warning("AEGIS_TENANTS is not valid JSON; ignoring.")
        # Seed static API keys (PaaS machine access). JSON list e.g.
        # [{"key":"aegis_sk_...","tenant_id":"acme","role":"service","sub":"acme-bot"}]
        self.SEED_API_KEYS = []
        raw_keys = os.getenv("AEGIS_API_KEYS", "").strip()
        if raw_keys:
            try:
                parsed = json.loads(raw_keys)
                if isinstance(parsed, list):
                    self.SEED_API_KEYS = [k for k in parsed if isinstance(k, dict)]
            except Exception:
                logger.warning("AEGIS_API_KEYS is not valid JSON; ignoring.")

        # --- Persistent governance state (consent/pending/replay) ---
        self.STATE_DB_PATH = os.getenv(
            "AEGIS_STATE_DB_PATH",
            os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "governance_state.db")),
        )

        # --- Trusted execution (TEE / confidential compute) ---
        # Enforces confidential-processing controls before policy/execution.
        self.TEE_ENFORCED = _get_bool("AEGIS_TEE_ENFORCED", default=self.IS_PRODUCTION)
        self.TEE_ENFORCE_NON_PROD = _get_bool("AEGIS_TEE_ENFORCE_NON_PROD", default=False)
        self.TEE_FAIL_CLOSED = _get_bool("AEGIS_TEE_FAIL_CLOSED", default=self.IS_PRODUCTION or self.TEE_ENFORCED)
        self.TEE_PROVIDER = os.getenv("AEGIS_TEE_PROVIDER", "simulated").strip().lower() or "simulated"
        self.TEE_PROVIDER = (
            self.TEE_PROVIDER
            .replace("_", "-")
            .replace(" ", "-")
        )
        self.TEE_INTERFACE_ID = os.getenv("AEGIS_TEE_INTERFACE_ID", "aegis-tee-v1").strip() or "aegis-tee-v1"
        self.TEE_ATTESTATION_REQUIRED = _get_bool(
            "AEGIS_TEE_ATTESTATION_REQUIRED", default=self.IS_PRODUCTION or self.TEE_ENFORCED
        )
        self.TEE_REQUIRE_SIGNED_ATTESTATION = _get_bool(
            "AEGIS_TEE_REQUIRE_SIGNED_ATTESTATION", default=self.IS_PRODUCTION or self.TEE_ATTESTATION_REQUIRED
        )
        self.TEE_ATTESTATION_MAX_AGE_SECONDS = int(
            os.getenv("AEGIS_TEE_ATTESTATION_MAX_AGE_SECONDS", "900")
        )
        self.TEE_NONCE_REQUIRED = _get_bool(
            "AEGIS_TEE_NONCE_REQUIRED", default=self.TEE_ATTESTATION_REQUIRED
        )
        self.TEE_NONCE_ONE_TIME = _get_bool("AEGIS_TEE_NONCE_ONE_TIME", default=True)
        self.TEE_CHALLENGE_REQUIRED = _get_bool("AEGIS_TEE_CHALLENGE_REQUIRED", default=False)
        self.TEE_CHALLENGE_TTL_SECONDS = int(os.getenv("AEGIS_TEE_CHALLENGE_TTL_SECONDS", "120"))
        self.TEE_CHALLENGE_MAX_ACTIVE = int(os.getenv("AEGIS_TEE_CHALLENGE_MAX_ACTIVE", "128"))
        # JSON string or path to an attestation JSON file.
        self.TEE_ATTESTATION_DOC = os.getenv("AEGIS_TEE_ATTESTATION_DOC", "").strip()
        self.TEE_EXPECTED_MEASUREMENTS = _get_csv_list(
            "AEGIS_TEE_EXPECTED_MEASUREMENTS", default=""
        )
        self.TEE_EXPECTED_SIGNERS = _get_csv_list("AEGIS_TEE_EXPECTED_SIGNERS", default="")
        self.TEE_TRUSTED_ROOT_CERT_SHA256 = _get_csv_list(
            "AEGIS_TEE_TRUSTED_ROOT_CERT_SHA256", default=""
        )
        # Optional certificate revocation deny-lists (hex lowercase).
        self.TEE_REVOKED_CERT_SHA256 = _get_csv_list(
            "AEGIS_TEE_REVOKED_CERT_SHA256", default=""
        )
        self.TEE_REVOKED_CERT_SERIALS = _get_csv_list(
            "AEGIS_TEE_REVOKED_CERT_SERIALS", default=""
        )
        # Optional signer revocation list (logical identity revocation).
        self.TEE_REVOKED_SIGNERS = _get_csv_list(
            "AEGIS_TEE_REVOKED_SIGNERS", default=""
        )
        # Stricter certificate-chain validation controls.
        self.TEE_REQUIRE_CERT_CHAIN_CA = _get_bool(
            "AEGIS_TEE_REQUIRE_CERT_CHAIN_CA", default=self.IS_PRODUCTION
        )
        self.TEE_REQUIRE_SELF_SIGNED_ROOT = _get_bool(
            "AEGIS_TEE_REQUIRE_SELF_SIGNED_ROOT", default=self.IS_PRODUCTION
        )
        # Ensure critical attestation fields are present in signed claims
        # (not just outer document fields).
        self.TEE_REQUIRE_SIGNED_CLAIM_BINDING = _get_bool(
            "AEGIS_TEE_REQUIRE_SIGNED_CLAIM_BINDING", default=self.IS_PRODUCTION
        )
        self.TEE_ATTESTATION_MAX_FUTURE_SKEW_SECONDS = int(
            os.getenv("AEGIS_TEE_ATTESTATION_MAX_FUTURE_SKEW_SECONDS", "60")
        )
        # Provider-native evidence shape checks.
        self.TEE_PROVIDER_EVIDENCE_STRICT = _get_bool(
            "AEGIS_TEE_PROVIDER_EVIDENCE_STRICT", default=self.IS_PRODUCTION
        )
        self.TEE_PROVIDER_EXTRA_REQUIRED_CLAIMS = _get_csv_list(
            "AEGIS_TEE_PROVIDER_EXTRA_REQUIRED_CLAIMS", default=""
        )
        # Optional OCSP stapled status requirement in attestation docs.
        self.TEE_REQUIRE_OCSP_STAPLE = _get_bool(
            "AEGIS_TEE_REQUIRE_OCSP_STAPLE", default=False
        )
        self.TEE_OCSP_MAX_AGE_SECONDS = int(
            os.getenv("AEGIS_TEE_OCSP_MAX_AGE_SECONDS", "3600")
        )
        self.TEE_ALLOW_EXTERNAL_LLM = _get_bool("AEGIS_TEE_ALLOW_EXTERNAL_LLM", default=False)
        self.TEE_ALLOW_LIVE_CONNECTORS = _get_bool("AEGIS_TEE_ALLOW_LIVE_CONNECTORS", default=False)
        self.TEE_RUNTIME_REVALIDATE_SECONDS = int(
            os.getenv("AEGIS_TEE_RUNTIME_REVALIDATE_SECONDS", "30")
        )
        # Execution requires freshly issued attestation (limits replay window
        # even if one-time nonce mode is disabled for polling UX).
        self.TEE_EXECUTION_REQUIRE_FRESH_ATTESTATION = _get_bool(
            "AEGIS_TEE_EXECUTION_REQUIRE_FRESH_ATTESTATION",
            default=self.IS_PRODUCTION or self.TEE_ENFORCED,
        )
        self.TEE_EXECUTION_MAX_ATTESTATION_AGE_SECONDS = int(
            os.getenv("AEGIS_TEE_EXECUTION_MAX_ATTESTATION_AGE_SECONDS", "180")
        )
        self.TEE_DRIFT_DETECTION_ENABLED = _get_bool(
            "AEGIS_TEE_DRIFT_DETECTION_ENABLED", default=self.IS_PRODUCTION or self.TEE_ENFORCED
        )
        self.TEE_FAIL_ON_MEASUREMENT_DRIFT = _get_bool(
            "AEGIS_TEE_FAIL_ON_MEASUREMENT_DRIFT",
            default=self.IS_PRODUCTION or self.TEE_DRIFT_DETECTION_ENABLED,
        )
        self.TEE_ALLOW_MEASUREMENT_ROTATION = _get_bool(
            "AEGIS_TEE_ALLOW_MEASUREMENT_ROTATION", default=False
        )
        self.TEE_DRIFT_MAX_STALENESS_SECONDS = int(
            os.getenv("AEGIS_TEE_DRIFT_MAX_STALENESS_SECONDS", "900")
        )

        # Artifact integrity / provenance checks for enclave/container runtime.
        self.TEE_ARTIFACT_VERIFICATION_REQUIRED = _get_bool(
            "AEGIS_TEE_ARTIFACT_VERIFICATION_REQUIRED", default=self.IS_PRODUCTION
        )
        self.TEE_BINARY_PATH = os.getenv("AEGIS_TEE_BINARY_PATH", "").strip()
        self.TEE_BINARY_ALLOWED_SHA256 = _get_csv_list("AEGIS_TEE_BINARY_ALLOWED_SHA256", default="")
        self.TEE_IMAGE_DIGEST = os.getenv("AEGIS_TEE_IMAGE_DIGEST", "").strip()
        self.TEE_IMAGE_ALLOWED_DIGESTS = _get_csv_list("AEGIS_TEE_IMAGE_ALLOWED_DIGESTS", default="")
        self.TEE_SBOM_PATH = os.getenv("AEGIS_TEE_SBOM_PATH", "").strip()
        self.TEE_PROVENANCE_PATH = os.getenv("AEGIS_TEE_PROVENANCE_PATH", "").strip()
        self.TEE_PROVENANCE_PUBLIC_KEY_PEM = os.getenv("AEGIS_TEE_PROVENANCE_PUBLIC_KEY_PEM", "").strip()
        self.TEE_PROVENANCE_SIGNATURE_B64 = os.getenv("AEGIS_TEE_PROVENANCE_SIGNATURE_B64", "").strip()
        self.TEE_PROVENANCE_MAX_AGE_SECONDS = int(
            os.getenv("AEGIS_TEE_PROVENANCE_MAX_AGE_SECONDS", "86400")
        )
        self.TEE_PROVENANCE_ALLOWED_SIGNERS = _get_csv_list(
            "AEGIS_TEE_PROVENANCE_ALLOWED_SIGNERS", default=""
        )
        self.TEE_PROVENANCE_REQUIRE_SIGNER = _get_bool(
            "AEGIS_TEE_PROVENANCE_REQUIRE_SIGNER", default=self.IS_PRODUCTION
        )
        self.TEE_PROVENANCE_REQUIRE_MATERIALS = _get_bool(
            "AEGIS_TEE_PROVENANCE_REQUIRE_MATERIALS", default=self.IS_PRODUCTION
        )
        self.TEE_PROVENANCE_REQUIRED_MATERIALS = _get_csv_list(
            "AEGIS_TEE_PROVENANCE_REQUIRED_MATERIALS",
            default="image_digest,sbom_sha256,binary_sha256",
        )

        # Side-channel hardening profile validation.
        self.TEE_HARDENING_PROFILE_REQUIRED = _get_bool(
            "AEGIS_TEE_HARDENING_PROFILE_REQUIRED", default=self.IS_PRODUCTION
        )
        self.TEE_HARDENING_PROFILE_PATH = os.getenv("AEGIS_TEE_HARDENING_PROFILE_PATH", "").strip()
        self.TEE_REQUIRED_HARDENING_CONTROLS = _get_csv_list(
            "AEGIS_TEE_REQUIRED_HARDENING_CONTROLS",
            default=(
                "kernel_patched,cpu_microcode_current,smt_disabled,"
                "speculative_mitigations_enabled,perf_counters_restricted,debug_interfaces_disabled"
            ),
        )
        self.TEE_HARDENING_MAX_AGE_SECONDS = int(
            os.getenv("AEGIS_TEE_HARDENING_MAX_AGE_SECONDS", "86400")
        )
        self.TEE_HARDENING_REQUIRE_EVIDENCE = _get_bool(
            "AEGIS_TEE_HARDENING_REQUIRE_EVIDENCE", default=self.IS_PRODUCTION
        )
        self.TEE_HARDENING_EVIDENCE_MAX_AGE_SECONDS = int(
            os.getenv("AEGIS_TEE_HARDENING_EVIDENCE_MAX_AGE_SECONDS", "86400")
        )
        self.TEE_HARDENING_REQUIRE_SIGNED_PROFILE = _get_bool(
            "AEGIS_TEE_HARDENING_REQUIRE_SIGNED_PROFILE", default=False
        )
        self.TEE_HARDENING_PROFILE_PUBLIC_KEY_PEM = os.getenv(
            "AEGIS_TEE_HARDENING_PROFILE_PUBLIC_KEY_PEM", ""
        ).strip()
        self.TEE_HARDENING_PROFILE_SIGNATURE_B64 = os.getenv(
            "AEGIS_TEE_HARDENING_PROFILE_SIGNATURE_B64", ""
        ).strip()

        # Network egress policy (deny by default in production TEE).
        self.TEE_EGRESS_DENY_BY_DEFAULT = _get_bool(
            "AEGIS_TEE_EGRESS_DENY_BY_DEFAULT", default=self.IS_PRODUCTION or self.TEE_ENFORCED
        )
        self.TEE_EGRESS_ALLOW_PRIVATE_ENDPOINTS = _get_bool(
            "AEGIS_TEE_EGRESS_ALLOW_PRIVATE_ENDPOINTS", default=True
        )
        self.TEE_EGRESS_ALLOWED_HOSTS = _get_csv_list(
            "AEGIS_TEE_EGRESS_ALLOWED_HOSTS", default="127.0.0.1,localhost"
        )
        self.TEE_EGRESS_ALLOWED_SCHEMES = _get_csv_list(
            "AEGIS_TEE_EGRESS_ALLOWED_SCHEMES", default="https"
        )
        if "http" not in [s.lower() for s in self.TEE_EGRESS_ALLOWED_SCHEMES]:
            # local loopback model runtimes may use HTTP.
            self.TEE_EGRESS_ALLOWED_SCHEMES.append("http")

        # Key release policy binding (KMS/HSM broker).
        self.TEE_KEY_RELEASE_PROVIDER = (
            os.getenv("AEGIS_TEE_KEY_RELEASE_PROVIDER", "local_env").strip().lower() or "local_env"
        )
        self.TEE_KEY_RELEASE_REQUIRE_ATTESTATION = _get_bool(
            "AEGIS_TEE_KEY_RELEASE_REQUIRE_ATTESTATION",
            default=self.IS_PRODUCTION or self.TEE_ENFORCED,
        )
        self.TEE_KEY_BROKER_URL = os.getenv("AEGIS_TEE_KEY_BROKER_URL", "").strip()
        self.TEE_KEY_BROKER_TIMEOUT_SECONDS = int(
            os.getenv("AEGIS_TEE_KEY_BROKER_TIMEOUT_SECONDS", "15")
        )
        self.TEE_KEY_RESOURCE_URI = os.getenv("AEGIS_TEE_KEY_RESOURCE_URI", "").strip()
        self.TEE_KEY_RELEASE_AUDIENCE = os.getenv("AEGIS_TEE_KEY_RELEASE_AUDIENCE", "aegis-tee-key-release").strip()
        self.TEE_KEY_CACHE_TTL_SECONDS = int(os.getenv("AEGIS_TEE_KEY_CACHE_TTL_SECONDS", "120"))
        self.TEE_KEY_BROKER_MTLS_ENABLED = _get_bool(
            "AEGIS_TEE_KEY_BROKER_MTLS_ENABLED", default=False
        )
        self.TEE_KEY_BROKER_CLIENT_CERT_PATH = os.getenv(
            "AEGIS_TEE_KEY_BROKER_CLIENT_CERT_PATH", ""
        ).strip()
        self.TEE_KEY_BROKER_CLIENT_KEY_PATH = os.getenv(
            "AEGIS_TEE_KEY_BROKER_CLIENT_KEY_PATH", ""
        ).strip()
        self.TEE_KEY_BROKER_CA_BUNDLE_PATH = os.getenv(
            "AEGIS_TEE_KEY_BROKER_CA_BUNDLE_PATH", ""
        ).strip()
        self.TEE_KEY_BROKER_REQUIRE_TOKEN = _get_bool(
            "AEGIS_TEE_KEY_BROKER_REQUIRE_TOKEN", default=self.IS_PRODUCTION
        )
        self.TEE_KEY_BROKER_TOKEN_TTL_SECONDS = int(
            os.getenv("AEGIS_TEE_KEY_BROKER_TOKEN_TTL_SECONDS", "120")
        )
        self.TEE_KEY_BROKER_TOKEN_AUDIENCE = os.getenv(
            "AEGIS_TEE_KEY_BROKER_TOKEN_AUDIENCE",
            self.TEE_KEY_RELEASE_AUDIENCE or "aegis-tee-key-release",
        ).strip()
        self.TEE_KEY_BROKER_EXPECT_NONCE_ECHO = _get_bool(
            "AEGIS_TEE_KEY_BROKER_EXPECT_NONCE_ECHO", default=True
        )

        # Envelope encryption for execution payloads handled in trusted path.
        self.TEE_SEAL_PAYLOADS = _get_bool("AEGIS_TEE_SEAL_PAYLOADS", default=self.TEE_ENFORCED)
        self.TEE_SEAL_KEY_ID = os.getenv("AEGIS_TEE_SEAL_KEY_ID", "aegis-tee-k1").strip() or "aegis-tee-k1"
        self.TEE_SEAL_KEY_B64 = os.getenv("AEGIS_TEE_SEAL_KEY_B64", "").strip()
        self.TEE_SEAL_REQUIRE_KEY = _get_bool(
            "AEGIS_TEE_SEAL_REQUIRE_KEY",
            default=self.IS_PRODUCTION and self.TEE_SEAL_PAYLOADS,
        )
        self.TEE_REQUIRE_CONFIDENTIAL_LOCAL_MODEL = _get_bool(
            "AEGIS_TEE_REQUIRE_CONFIDENTIAL_LOCAL_MODEL", default=self.IS_PRODUCTION
        )
        self.LOCAL_TEE_MODEL_ENDPOINT = os.getenv(
            "AEGIS_LOCAL_TEE_MODEL_ENDPOINT", "http://127.0.0.1:11434/api/generate"
        ).strip()
        self.LOCAL_TEE_MODEL_NAME = os.getenv("AEGIS_LOCAL_TEE_MODEL_NAME", "llama3.1").strip() or "llama3.1"
        self.LOCAL_TEE_MODEL_TIMEOUT_SECONDS = int(
            os.getenv("AEGIS_LOCAL_TEE_MODEL_TIMEOUT_SECONDS", "20")
        )

        # --- Confidential Sandbox "Open answers" mode -----------------------
        # Lets the sandbox answer ANY question. Sealed/local by default.
        # Cloud providers (Gemini/OpenAI) necessarily RECEIVE the prompt, so
        # external egress is OFF unless explicitly enabled; the sealed "no LLM
        # can see it" guarantee only holds for the local path.
        self.TEE_OPEN_MODE_ENABLED = _get_bool("AEGIS_TEE_OPEN_MODE_ENABLED", default=True)
        # Hard privacy lock: when true, OpenAI/Gemini providers are never called.
        # This guarantees prompt data does not leave AEGIS even if API keys exist.
        self.TEE_NO_EXTERNAL_DATA_EGRESS = _get_bool(
            "AEGIS_TEE_NO_EXTERNAL_DATA_EGRESS",
            default=True,
        )
        # Hard gate for any cloud egress from the sandbox. Even if a key is set,
        # nothing leaves unless this is true AND TEE is not sealing off external LLMs.
        self.TEE_OPEN_ALLOW_EXTERNAL = _get_bool("AEGIS_TEE_OPEN_ALLOW_EXTERNAL", default=False)
        # Extra guardrail for open mode: require a valid TEE attestation before
        # any prompt can be sent to an external provider.
        self.TEE_OPEN_REQUIRE_ATTESTATION = _get_bool(
            "AEGIS_TEE_OPEN_REQUIRE_ATTESTATION",
            default=self.TEE_ATTESTATION_REQUIRED or self.TEE_ENFORCED,
        )
        # Optional: require GPU attestation even for open provider calls.
        # If not explicitly set, this is later aligned to TEE_REQUIRE_GPU_ATTESTATION.
        self.TEE_OPEN_REQUIRE_GPU_ATTESTATION = _get_bool(
            "AEGIS_TEE_OPEN_REQUIRE_GPU_ATTESTATION", default=False
        )
        # local | openai | gemini  (used when a request does not specify a provider)
        self.TEE_OPEN_DEFAULT_PROVIDER = (
            os.getenv("AEGIS_TEE_OPEN_DEFAULT_PROVIDER", "local").strip().lower() or "local"
        )
        # Redact secrets/PII from the prompt before any external call.
        self.TEE_OPEN_REDACT = _get_bool("AEGIS_TEE_OPEN_REDACT", default=True)

        # --- Sealed Relay ----------------------------------------------------
        # "Use the external LLM API key to answer ANY prompt, but the provider
        # must never be able to receive/store the sensitive data."
        #   1) the prompt is pseudonymized inside the boundary (vault never leaves),
        #   2) the EXACT outbound wire (URL + body) is DLP-scanned; residual
        #      sensitive values are re-vaulted and the wire is rebuilt,
        #   3) a wire that cannot be proven clean is NEVER sent — the prompt is
        #      answered by the local in-boundary engine instead (fail-safe),
        #   4) the provider's answer is re-hydrated locally, so the user still
        #      gets a complete answer with their real values.
        # Because no sensitive value can leave, the relay is allowed even while
        # TEE_NO_EXTERNAL_DATA_EGRESS / TEE_OPEN_ALLOW_EXTERNAL keep RAW
        # (plaintext) egress locked. Set false to restore the hard lock.
        self.TEE_SEALED_RELAY = _get_bool("AEGIS_TEE_SEALED_RELAY", default=True)
        # Verify the exact outbound bytes before sending (required for relay;
        # disabling this also disables the relay).
        self.TEE_WIRE_DLP = _get_bool("AEGIS_TEE_WIRE_DLP", default=True)
        self.TEE_WIRE_DLP_MAX_PASSES = max(1, int(os.getenv("AEGIS_TEE_WIRE_DLP_MAX_PASSES", "2")))
        # Org-specific words that must never leave (project codenames, customer
        # names, cluster names, ...). Comma separated.
        self.TEE_SENSITIVE_TERMS = _get_csv_list("AEGIS_TEE_SENSITIVE_TERMS", default="")
        # Extra internal DNS suffixes to vault in addition to the built-ins
        # (internal/local/corp/lan/intra/intranet/svc), e.g. "acme.in,acme.dev".
        self.TEE_INTERNAL_DOMAINS = _get_csv_list("AEGIS_TEE_INTERNAL_DOMAINS", default="")
        # If true, PII-bearing prompts still pause for human consent even though
        # the relay guarantees only placeholders can leave.
        self.TEE_RELAY_CONSENT_ON_SENSITIVE = _get_bool(
            "AEGIS_TEE_RELAY_CONSENT_ON_SENSITIVE", default=False
        )
        # Dev convenience: regenerate + hot-load the host-bound CPU/GPU
        # attestation bundle at startup so the attestation chain shows VALID
        # after every restart or code change (the software layer hashes the
        # live app binary, so any code edit invalidates an old reference).
        # Never runs in production.
        self.TEE_AUTO_LOCAL_ATTESTATION = _get_bool(
            "AEGIS_TEE_AUTO_LOCAL_ATTESTATION", default=not self.IS_PRODUCTION
        )
        # --- Sealed RAG: ground the Sealed Relay in private OKF knowledge -----
        # Relevant OKF/runbook snippets are retrieved LOCALLY, pseudonymized
        # together with the question, and DLP-verified before the composed
        # prompt leaves — so the external model answers with organizational
        # context while the vault guarantee covers the knowledge too.
        self.TEE_RELAY_OKF_GROUNDING = _get_bool("AEGIS_TEE_RELAY_OKF_GROUNDING", default=True)
        self.TEE_RELAY_OKF_TOP_K = max(1, int(os.getenv("AEGIS_TEE_RELAY_OKF_TOP_K", "3")))
        self.TEE_RELAY_OKF_SNIPPET_CHARS = max(
            120, int(os.getenv("AEGIS_TEE_RELAY_OKF_SNIPPET_CHARS", "600"))
        )
        self.TEE_RELAY_OKF_MIN_SCORE = float(os.getenv("AEGIS_TEE_RELAY_OKF_MIN_SCORE", "0.1"))
        # --- OKF policy enforcement ON the sandbox prompt itself --------------
        # Every sandbox run is checked against the SIGNED OKF policy context
        # (policy_constraint + approval_matrix) for the environment, before it
        # executes. The signed docs can DENY a topic, require CONSENT, or require
        # a human ack before restricted data reaches an external provider — so
        # the sandbox becomes a governed surface, not just a sealed one.
        self.TEE_OKF_POLICY_ENFORCED = _get_bool("AEGIS_TEE_OKF_POLICY_ENFORCED", default=True)
        # Failsafe (mirrors the OKF guardrail "on policy errors, return DENY"):
        # if the signed policy can't be loaded, deny in prod, allow in dev.
        self.TEE_OKF_POLICY_FAIL_CLOSED = _get_bool(
            "AEGIS_TEE_OKF_POLICY_FAIL_CLOSED", default=self.IS_PRODUCTION
        )

        self.TEE_OPEN_TIMEOUT_SECONDS = int(os.getenv("AEGIS_TEE_OPEN_TIMEOUT_SECONDS", "30"))
        # OpenAI (falls back to the RAG OpenAI key/base if set).
        self.TEE_OPENAI_API_KEY = (
            os.getenv("AEGIS_TEE_OPENAI_API_KEY")
            or os.getenv("AEGIS_OPENAI_API_KEY")
            or os.getenv("OPENAI_API_KEY", "")
        )
        self.TEE_OPENAI_BASE_URL = os.getenv(
            "AEGIS_TEE_OPENAI_BASE_URL", "https://api.openai.com/v1"
        ).rstrip("/")
        self.TEE_OPENAI_MODEL = os.getenv("AEGIS_TEE_OPENAI_MODEL", "gpt-4.1-mini").strip()
        # Gemini.
        self.TEE_GEMINI_API_KEY = (
            os.getenv("AEGIS_TEE_GEMINI_API_KEY") or os.getenv("AEGIS_GEMINI_API_KEY", "")
        )
        self.TEE_GEMINI_BASE_URL = os.getenv(
            "AEGIS_TEE_GEMINI_BASE_URL", "https://generativelanguage.googleapis.com"
        ).rstrip("/")
        self.TEE_GEMINI_MODEL = os.getenv("AEGIS_TEE_GEMINI_MODEL", "gemini-2.0-flash").strip()

        # --- Confidential inference (LLM inside a hardware-attested enclave) --
        # The prompt is envelope-encrypted (AES-256-GCM) and only CIPHERTEXT
        # crosses the wire; it is decrypted only inside an attested TEE running an
        # open model. The model host never sees plaintext, so the "cannot be
        # collected even during inference" guarantee holds cryptographically.
        # This is NOT the public OpenAI/Gemini API (those cannot attest an enclave).
        self.TEE_CONFIDENTIAL_INFERENCE_ENABLED = _get_bool(
            "AEGIS_TEE_CONFIDENTIAL_INFERENCE_ENABLED", default=False
        )
        self.TEE_CONFIDENTIAL_INFERENCE_ENDPOINT = os.getenv(
            "AEGIS_TEE_CONFIDENTIAL_INFERENCE_ENDPOINT", "http://127.0.0.1:8891/infer"
        ).strip()
        self.TEE_CONFIDENTIAL_INFERENCE_REQUIRE_ATTESTATION = _get_bool(
            "AEGIS_TEE_CONFIDENTIAL_INFERENCE_REQUIRE_ATTESTATION", default=True
        )
        self.TEE_CONFIDENTIAL_INFERENCE_TIMEOUT_SECONDS = int(
            os.getenv("AEGIS_TEE_CONFIDENTIAL_INFERENCE_TIMEOUT_SECONDS", "45")
        )
        self.TEE_CONFIDENTIAL_INFERENCE_MODEL = os.getenv(
            "AEGIS_TEE_CONFIDENTIAL_INFERENCE_MODEL", "confidential-local"
        ).strip()

        # --- Full-system attestation chain (boot-chain + software + GPU) -----
        # Implements the layered TEE trust model: hardware attestation ->
        # measured boot chain (firmware/bootloader/kernel/cmdline/initramfs) ->
        # software attestation (live app-binary hash) -> GPU TEE, each compared
        # against a FRESH known-good reference registry (the docs' key drawback:
        # stale references silently weaken verification).
        # JSON string or path to the known-good reference registry.
        self.TEE_REFERENCE_MEASUREMENTS = os.getenv("AEGIS_TEE_REFERENCE_MEASUREMENTS", "").strip()
        # Reference registry is only trusted if refreshed within this window.
        self.TEE_REFERENCE_MAX_AGE_SECONDS = int(
            os.getenv("AEGIS_TEE_REFERENCE_MAX_AGE_SECONDS", "2592000")  # 30 days
        )
        self.TEE_FAIL_ON_STALE_REFERENCE = _get_bool(
            "AEGIS_TEE_FAIL_ON_STALE_REFERENCE", default=self.IS_PRODUCTION
        )
        self.TEE_REQUIRE_REFERENCE_MEASUREMENTS = _get_bool(
            "AEGIS_TEE_REQUIRE_REFERENCE_MEASUREMENTS",
            default=self.IS_PRODUCTION and self.TEE_ENFORCED,
        )
        self.TEE_BOOT_CHAIN_COMPONENTS = _get_csv_list(
            "AEGIS_TEE_BOOT_CHAIN_COMPONENTS",
            default="firmware,bootloader,kernel,kernel_cmdline,initramfs",
        )
        self.TEE_REQUIRE_BOOT_CHAIN_COMPOSITE = _get_bool(
            "AEGIS_TEE_REQUIRE_BOOT_CHAIN_COMPOSITE",
            default=self.IS_PRODUCTION and self.TEE_ENFORCED,
        )
        self.TEE_SOFTWARE_ATTESTATION_REQUIRED = _get_bool(
            "AEGIS_TEE_SOFTWARE_ATTESTATION_REQUIRED",
            default=self.IS_PRODUCTION and self.TEE_ENFORCED,
        )
        self.TEE_SOFTWARE_ATTESTATION_GATE_REQUIRED = _get_bool(
            "AEGIS_TEE_SOFTWARE_ATTESTATION_GATE_REQUIRED",
            default=self.IS_PRODUCTION and self.TEE_ENFORCED,
        )
        self.TEE_SOFTWARE_ATTESTATION_ALLOWED_VERIFIERS = _get_csv_list(
            "AEGIS_TEE_SOFTWARE_ATTESTATION_ALLOWED_VERIFIERS",
            default="initramfs,snpguard,aegis-runtime",
        )
        self.TEE_SOFTWARE_ATTESTATION_MAX_AGE_SECONDS = int(
            os.getenv("AEGIS_TEE_SOFTWARE_ATTESTATION_MAX_AGE_SECONDS", "900")
        )
        # GPU TEE (e.g. NVIDIA Confidential Compute) — the second enclave used by
        # PrivateLLM-style inference; the prompt is decrypted only inside it.
        self.TEE_GPU_ATTESTATION_DOC = os.getenv("AEGIS_TEE_GPU_ATTESTATION_DOC", "").strip()
        self.TEE_GPU_ATTESTATION_DOCS = _get_csv_list("AEGIS_TEE_GPU_ATTESTATION_DOCS", default="")
        self.TEE_GPU_EXPECTED_MEASUREMENTS = _get_csv_list("AEGIS_TEE_GPU_EXPECTED_MEASUREMENTS", default="")
        self.TEE_GPU_EXPECTED_SIGNERS = _get_csv_list("AEGIS_TEE_GPU_EXPECTED_SIGNERS", default="")
        self.TEE_GPU_VERIFICATION_MODE = (
            os.getenv("AEGIS_TEE_GPU_VERIFICATION_MODE", "any").strip().lower() or "any"
        )
        if self.TEE_GPU_VERIFICATION_MODE not in {"any", "all"}:
            logger.warning(
                "AEGIS_TEE_GPU_VERIFICATION_MODE must be 'any' or 'all'; got '%s'. Falling back to 'any'.",
                self.TEE_GPU_VERIFICATION_MODE,
            )
            self.TEE_GPU_VERIFICATION_MODE = "any"
        # Require a valid GPU attestation before confidential inference runs.
        self.TEE_REQUIRE_GPU_ATTESTATION = _get_bool(
            "AEGIS_TEE_REQUIRE_GPU_ATTESTATION", default=False
        )
        if "AEGIS_TEE_OPEN_REQUIRE_GPU_ATTESTATION" not in os.environ:
            self.TEE_OPEN_REQUIRE_GPU_ATTESTATION = bool(self.TEE_REQUIRE_GPU_ATTESTATION)

        if self.IS_PRODUCTION:
            if not self.TEE_ENFORCED:
                raise RuntimeError("Refusing to start: TEE_ENFORCED must be true in production.")
            if not self.TEE_FAIL_CLOSED:
                raise RuntimeError("Refusing to start: TEE_FAIL_CLOSED must be true in production.")
            if not self.TEE_ATTESTATION_REQUIRED:
                raise RuntimeError("Refusing to start: TEE_ATTESTATION_REQUIRED must be true in production.")
            if (
                self.TEE_EXECUTION_REQUIRE_FRESH_ATTESTATION
                and self.TEE_EXECUTION_MAX_ATTESTATION_AGE_SECONDS <= 0
            ):
                raise RuntimeError(
                    "Refusing to start: AEGIS_TEE_EXECUTION_MAX_ATTESTATION_AGE_SECONDS must be > 0."
                )
            if self.TEE_KEY_BROKER_MTLS_ENABLED and (
                not self.TEE_KEY_BROKER_CLIENT_CERT_PATH or not self.TEE_KEY_BROKER_CLIENT_KEY_PATH
            ):
                raise RuntimeError(
                    "Refusing to start: mTLS key broker is enabled but client cert/key paths are missing."
                )

        # --- RAG / LLM diagnosis settings ---
        # local  -> deterministic embedding + local generation (offline-safe)
        # others -> remote embedding + LLM generation via OpenAI-compatible API
        self.RAG_ENABLED = _get_bool("AEGIS_RAG_ENABLED", default=True)
        self.RAG_PROVIDER = os.getenv("AEGIS_RAG_PROVIDER", "local").strip().lower()
        self.RAG_TOP_K = int(os.getenv("AEGIS_RAG_TOP_K", "4"))
        self.RAG_EMBEDDING_MODEL = os.getenv("AEGIS_RAG_EMBEDDING_MODEL", "text-embedding-3-small")
        self.RAG_CHAT_MODEL = os.getenv("AEGIS_RAG_CHAT_MODEL", "gpt-4.1-mini")
        self.RAG_OPENAI_API_KEY = os.getenv("AEGIS_OPENAI_API_KEY") or os.getenv("OPENAI_API_KEY", "")
        self.RAG_OPENAI_BASE_URL = os.getenv("AEGIS_OPENAI_BASE_URL", "https://api.openai.com/v1")
        self.RAG_ALLOW_EXTERNAL_IN_PRODUCTION = _get_bool(
            "AEGIS_RAG_ALLOW_EXTERNAL_IN_PRODUCTION", default=False
        )
        if (
            self.IS_PRODUCTION
            and not self.RAG_ALLOW_EXTERNAL_IN_PRODUCTION
            and self.RAG_PROVIDER not in ("local", "local_tee")
        ):
            raise RuntimeError(
                "Refusing to start: production data-boundary policy requires "
                "AEGIS_RAG_PROVIDER=local/local_tee unless "
                "AEGIS_RAG_ALLOW_EXTERNAL_IN_PRODUCTION=true."
            )
        if (
            self.TEE_ENFORCED
            and not self.TEE_ALLOW_EXTERNAL_LLM
            and self.RAG_PROVIDER not in ("local", "local_tee")
        ):
            raise RuntimeError(
                "Refusing to start: TEE-enforced mode requires local-only diagnosis. "
                "Set AEGIS_RAG_PROVIDER=local/local_tee "
                "(or explicitly override with AEGIS_TEE_ALLOW_EXTERNAL_LLM=true)."
            )
        if (
            self.TEE_ENFORCED
            and self.TEE_REQUIRE_CONFIDENTIAL_LOCAL_MODEL
            and self.RAG_PROVIDER != "local_tee"
        ):
            raise RuntimeError(
                "Refusing to start: confidential model requirement is enabled, so "
                "AEGIS_RAG_PROVIDER must be 'local_tee'."
            )
        if (
            self.IS_PRODUCTION
            and self.TEE_ENFORCED
            and self.TEE_SEAL_PAYLOADS
            and self.TEE_KEY_RELEASE_PROVIDER == "local_env"
        ):
            raise RuntimeError(
                "Refusing to start: production TEE sealing cannot use local_env keys. "
                "Configure KMS/HSM-bound key release."
            )

        # --- Open Knowledge Format (OKF) bundle settings ---
        # Enables markdown+frontmatter knowledge bundle as primary RAG source.
        self.OKF_ENABLED = _get_bool("AEGIS_OKF_ENABLED", default=True)
        # If empty, defaults to backend/app/knowledge/okf derived at runtime.
        self.OKF_DIR = os.getenv("AEGIS_OKF_DIR", "").strip()
        # If enabled and no concept docs exist, autogenerate bundle from JSON data-plane.
        self.OKF_BOOTSTRAP = _get_bool("AEGIS_OKF_BOOTSTRAP", default=True)
        # Only these trust levels are eligible for active retrieval/policy decisions.
        trust_levels = os.getenv("AEGIS_OKF_ACTIVE_TRUST_LEVELS", "trusted_internal,reviewed")
        self.OKF_ACTIVE_TRUST_LEVELS = [
            lvl.strip() for lvl in trust_levels.split(",") if lvl.strip()
        ]
        # Signatures are required for active/reviewed docs in production.
        self.OKF_REQUIRE_SIGNATURES = _get_bool(
            "AEGIS_OKF_REQUIRE_SIGNATURES", default=self.IS_PRODUCTION
        )
        # Dev convenience: auto-sign unsigned docs on load (never for production).
        self.OKF_AUTO_SIGN_DEV = _get_bool(
            "AEGIS_OKF_AUTO_SIGN_DEV", default=not self.IS_PRODUCTION
        )
        self.OKF_SIGNER = os.getenv("AEGIS_OKF_SIGNER", "aegis.okf.system")
        self.OKF_DEFAULT_KEY_ID = os.getenv("AEGIS_OKF_DEFAULT_KEY_ID", "aegis-dev-key-1")
        self.OKF_DEFAULT_SIGNING_SECRET = os.getenv(
            "AEGIS_OKF_DEFAULT_SIGNING_SECRET", ""
        ).strip()
        # JSON map of key_id -> secret used for doc signing verification.
        # Example: {"aegis-prod-k1":"<secret>", "aegis-prod-k2":"<secret>"}
        raw_signing_keys = os.getenv("AEGIS_OKF_SIGNING_KEYS", "").strip()
        self.OKF_SIGNING_KEYS = {}
        if raw_signing_keys:
            try:
                parsed = json.loads(raw_signing_keys)
                if isinstance(parsed, dict):
                    self.OKF_SIGNING_KEYS = {
                        str(k): str(v) for k, v in parsed.items() if str(k) and str(v)
                    }
            except Exception:
                logger.warning(
                    "AEGIS_OKF_SIGNING_KEYS is not valid JSON; ignoring and falling back to local key."
                )
        if self.OKF_DEFAULT_KEY_ID not in self.OKF_SIGNING_KEYS:
            if self.OKF_DEFAULT_SIGNING_SECRET:
                self.OKF_SIGNING_KEYS[self.OKF_DEFAULT_KEY_ID] = self.OKF_DEFAULT_SIGNING_SECRET
            elif self.IS_PRODUCTION and self.OKF_REQUIRE_SIGNATURES:
                raise RuntimeError(
                    "Refusing to start: production OKF signature verification requires an explicit "
                    "signing key. Set AEGIS_OKF_SIGNING_KEYS (JSON map) or "
                    "AEGIS_OKF_DEFAULT_SIGNING_SECRET."
                )
            else:
                # Dev-only fallback seam.
                self.OKF_SIGNING_KEYS[self.OKF_DEFAULT_KEY_ID] = self.JIT_SECRET
        # Prompt hardening settings for OKF->LLM evidence path.
        self.OKF_PROMPT_SANITIZE = _get_bool("AEGIS_OKF_PROMPT_SANITIZE", default=True)
        self.OKF_PROMPT_MAX_CHARS = int(os.getenv("AEGIS_OKF_PROMPT_MAX_CHARS", "1400"))


# Singleton. Importing this in production with missing secrets raises at boot.
settings = Settings()

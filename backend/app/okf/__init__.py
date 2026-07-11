import os

from app.okf.repository import OkfKnowledgeRepository
from app.shared.config import settings

_okf_repo = None


def get_okf_repository(okf_dir: str = "") -> OkfKnowledgeRepository:
    global _okf_repo
    requested_dir = os.path.abspath(okf_dir) if okf_dir else ""
    if _okf_repo is None or (requested_dir and requested_dir != _okf_repo.okf_dir):
        default_okf_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "knowledge", "okf"))
        _okf_repo = OkfKnowledgeRepository(
            okf_dir=requested_dir or settings.OKF_DIR or default_okf_dir,
            signing_keys=settings.OKF_SIGNING_KEYS,
            default_key_id=settings.OKF_DEFAULT_KEY_ID,
            default_signer=settings.OKF_SIGNER,
            active_trust_levels=settings.OKF_ACTIVE_TRUST_LEVELS,
            require_signatures=settings.OKF_REQUIRE_SIGNATURES,
            auto_sign_dev=settings.OKF_AUTO_SIGN_DEV,
        )
    return _okf_repo


__all__ = ["OkfKnowledgeRepository", "get_okf_repository"]

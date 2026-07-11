"""
Sign all active OKF documents offline.

Use this before starting backend in production-like mode when
AEGIS_OKF_REQUIRE_SIGNATURES=true and active docs are missing signatures.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

BACKEND_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_ROOT not in sys.path:
    sys.path.insert(0, BACKEND_ROOT)

from app.okf import get_okf_repository


def _has_explicit_signing_material() -> bool:
    signing_keys = (os.getenv("AEGIS_OKF_SIGNING_KEYS") or "").strip()
    default_secret = (os.getenv("AEGIS_OKF_DEFAULT_SIGNING_SECRET") or "").strip()
    return bool(signing_keys or default_secret)


def main() -> int:
    parser = argparse.ArgumentParser(description="Sign active OKF documents.")
    parser.add_argument(
        "--signer",
        default="ops-admin",
        help="Signer identity to stamp into OKF frontmatter.",
    )
    args = parser.parse_args()

    if not _has_explicit_signing_material():
        raise SystemExit(
            "Refusing to sign OKF docs without explicit signing material. "
            "Load AEGIS_OKF_SIGNING_KEYS or AEGIS_OKF_DEFAULT_SIGNING_SECRET first "
            "(for local prod-test, run scripts/Set-AegisProdTestEnv.ps1 in the same shell)."
        )

    repo = get_okf_repository()
    result = repo.sign_active_documents(signer=args.signer)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

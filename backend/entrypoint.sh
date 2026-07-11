#!/bin/sh
# Persist the tamper-evident audit files on the /data volume.
#
# audit.log and audit.anchor are written to the backend root (a fixed path in
# app/shared/audit.py). We symlink them onto the mounted /data volume so the
# hash-linked chain survives container restarts. The state DB is already
# redirected to /data via AEGIS_STATE_DB_PATH.
set -e

mkdir -p /data
[ -e /data/audit.log ]    || : > /data/audit.log
[ -e /data/audit.anchor ] || : > /data/audit.anchor

ln -sf /data/audit.log    /app/audit.log
ln -sf /data/audit.anchor /app/audit.anchor

# Demo attestation: generate an agent-verified bundle so the attestation chain
# is green out of the box, and keep it fresh so it never goes stale. Skipped if
# you already point at real attestation docs, or set AEGIS_DEMO_ATTESTATION=false.
if [ "${AEGIS_DEMO_ATTESTATION:-true}" = "true" ] && [ -z "${AEGIS_TEE_REFERENCE_MEASUREMENTS:-}" ]; then
    echo "[entrypoint] generating demo attestation bundle (agent-verified)…"
    if python tools/make_attestation.py /data/attest_out >/dev/null 2>&1; then
        export AEGIS_TEE_ATTESTATION_DOC=/data/attest_out/cpu_attestation.json
        export AEGIS_TEE_GPU_ATTESTATION_DOC=/data/attest_out/gpu_attestation.json
        export AEGIS_TEE_REFERENCE_MEASUREMENTS=/data/attest_out/reference_measurements.json
        export AEGIS_TEE_NONCE_ONE_TIME=false
        export AEGIS_TEE_ATTESTATION_MAX_AGE_SECONDS=86400
        # Refresh hourly in the background so long-running containers stay valid.
        python tools/make_attestation.py /data/attest_out --refresh 3600 >/dev/null 2>&1 &
        echo "[entrypoint] attestation chain configured (demo)."
    else
        echo "[entrypoint] demo attestation generation failed; continuing without it."
    fi
fi

exec "$@"

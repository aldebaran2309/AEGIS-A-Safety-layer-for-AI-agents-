# AEGIS backend — FastAPI governance/TEE fabric.
FROM python:3.12-slim

# curl is only used by the container HEALTHCHECK; cryptography/cffi install from
# manylinux wheels so no compiler toolchain is required.
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# Application code + the confidential-enclave tools.
COPY app ./app
COPY tools ./tools
COPY entrypoint.sh /entrypoint.sh

# Non-root runtime user; /data holds the durable audit log + state DB and is a
# mount point (the named volume inherits this ownership on first creation).
RUN chmod +x /entrypoint.sh \
    && useradd --create-home --uid 10001 aegis \
    && mkdir -p /data \
    && chown -R aegis:aegis /app /data

USER aegis

ENV AEGIS_STATE_DB_PATH=/data/governance_state.db

EXPOSE 8002

HEALTHCHECK --interval=15s --timeout=4s --start-period=20s --retries=5 \
    CMD curl -fsS http://localhost:8002/api/health || exit 1

ENTRYPOINT ["/entrypoint.sh"]
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8002"]

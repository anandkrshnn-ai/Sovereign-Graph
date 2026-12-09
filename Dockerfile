# syntax=docker/dockerfile:1.7
# Multi-stage hardened container for Sovereign Graph API.
# Note: DuckDB is single-process; always run with --workers 1.

FROM python:3.12-slim AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    VENV_PATH=/opt/venv

RUN python -m venv "${VENV_PATH}"
ENV PATH="${VENV_PATH}/bin:${PATH}"

WORKDIR /src
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY packages ./packages
COPY main.py ./

RUN pip install --upgrade pip && pip install .


FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:${PATH}" \
    SOVEREIGN_ENV=production \
    SOVEREIGN_DATA_DIR=/var/lib/sovereign \
    SOVEREIGN_AUDIT_LOG=/var/lib/sovereign/audit.jsonl \
    SOVEREIGN_DUCKDB_PATH=/var/lib/sovereign/memory.duckdb \
    HOST=0.0.0.0 \
    PORT=8000

RUN groupadd --gid 10001 sovereign \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin sovereign \
    && mkdir -p /var/lib/sovereign /app \
    && chown -R sovereign:sovereign /var/lib/sovereign /app

COPY --from=builder /opt/venv /opt/venv
COPY --chown=sovereign:sovereign main.py /app/main.py

WORKDIR /app
USER 10001:10001

EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=2)" || exit 1

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]

# syntax=docker/dockerfile:1

# --- builder: install the package + its dependencies into a venv -----------
# Also doubles as the image used to run the synthetic log generator (see
# docker-compose.yml's `log-generator` service, target: builder) -- the
# generator only needs the stdlib, so this trades a slightly heavier
# generator image for a single Dockerfile instead of two.
FROM python:3.11-slim AS builder
WORKDIR /app
COPY pyproject.toml ./
COPY src ./src
COPY scripts ./scripts
RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONUNBUFFERED=1
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir .

# --- runtime: only the finished venv + rule content, no build tooling ------
FROM python:3.11-slim AS runtime
RUN useradd --create-home --uid 1000 appuser
WORKDIR /app
COPY --from=builder /opt/venv /opt/venv
COPY rules ./rules
ENV PATH="/opt/venv/bin:$PATH" \
    RULES_DIR=/app/rules \
    DATA_DIR=/app/data/samples \
    KB_PATH=/app/kb/knowledge.db \
    POLL_INTERVAL_SECONDS=1.0 \
    PYTHONUNBUFFERED=1
# /app/kb is created here, owned by appuser, so that when Docker
# initializes the `kb-data` named volume from this image it inherits that
# ownership. Only the non-root runtime containers mount it, which is what
# keeps the knowledge database writable without running anything as root.
RUN mkdir -p /app/data/samples /app/kb && chown -R appuser:appuser /app
USER appuser
# Default: the streaming detection engine. The `api` service in
# docker-compose overrides this to run the control plane + UI from the
# same image -- one build, two processes, one shared knowledge database.
ENTRYPOINT ["python", "-m", "detection_engine"]

# ── Base: Python with dependencies ──────────────────────────
FROM python:3.12-slim AS base

WORKDIR /app
ENV PATH="/app/.venv/bin:${PATH}"

RUN pip install uv

COPY pyproject.toml uv.lock README.md ./
RUN uv sync --locked --no-dev --no-install-project

COPY src/ ./src/
COPY playbooks/ ./playbooks/
COPY examples/triage/ ./examples/triage/
COPY migrations/ ./migrations/
COPY alembic.ini ./

RUN uv sync --locked --no-dev --no-editable

# Create non-root user for running services
RUN groupadd -r opensoar && useradd -r -g opensoar -d /app -s /sbin/nologin opensoar \
    && chown -R opensoar:opensoar /app

# ── Target: API server ──────────────────────────────────────
FROM base AS api
USER opensoar
EXPOSE 8000
CMD ["uvicorn", "opensoar.main:app", "--host", "0.0.0.0", "--port", "8000"]

# ── Target: Celery worker ───────────────────────────────────
FROM base AS worker
USER opensoar
CMD ["celery", "-A", "opensoar.worker.celery_app", "worker", "--loglevel=info", "--concurrency=4"]

# ── Target: Database migration ──────────────────────────────
FROM base AS migrate
USER opensoar
CMD ["alembic", "upgrade", "head"]

# ── Target: UI (React dashboard) ─────────────────────────────
FROM node:20-alpine AS ui-build
WORKDIR /app
COPY ui/package*.json ./
RUN npm ci --include=dev --legacy-peer-deps \
    && test -x node_modules/.bin/tsc || { \
        echo "UI dependencies are incomplete; check build network access to registry.npmjs.org." >&2; \
        exit 1; \
    }
COPY ui/ .
RUN npm run build

FROM nginx:alpine AS ui
COPY --from=ui-build /app/dist /usr/share/nginx/html
COPY ui/nginx.conf /etc/nginx/conf.d/default.conf
EXPOSE 80
CMD ["nginx", "-g", "daemon off;"]

# Default image for the API, UI, and PostgreSQL workers.
FROM base AS deploy
ARG INSTALL_TRIAGE=1
RUN if [ "$INSTALL_TRIAGE" = 1 ]; then uv sync --locked --no-dev --no-editable --extra triage; fi
COPY --from=ui-build --chown=opensoar:opensoar /app/dist /app/static
ENV QUEUE_BACKEND=postgres STATIC_DIR=/app/static
USER opensoar
EXPOSE 8000
CMD ["python", "-m", "opensoar.runner"]

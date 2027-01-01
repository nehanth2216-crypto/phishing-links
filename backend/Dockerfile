# Stage 1: Build static React landing page + Admin Console (zero Node runtime in production).
FROM node:22-alpine AS admin-ui-builder
WORKDIR /build/admin-ui
COPY admin-ui/package.json admin-ui/package-lock.json* ./
RUN npm ci || npm install
COPY admin-ui ./
RUN npm run build

# Stage 2: Build readable Chromium MV3 extension bundle so Render/CI never need committed dist/ files.
FROM node:22-alpine AS extension-builder
WORKDIR /build/extension
COPY extension/package.json extension/package-lock.json* ./
RUN npm ci || npm install
COPY extension ./
RUN npm run build && npm run validate

# Stage 3: Minimal Python runtime image serving API + static / + /admin + downloadable extension ZIP.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/backend \
    PORT=8000

WORKDIR /app

COPY backend/requirements.txt /app/backend/requirements.txt
RUN pip install --no-cache-dir -r /app/backend/requirements.txt \
    && groupadd --gid 10001 plc \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin plc

COPY backend /app/backend
COPY scripts /app/scripts
COPY model_store /app/model_store
COPY --from=extension-builder /build/extension/dist /app/extension/dist
COPY --from=admin-ui-builder /build/admin-ui/dist /app/admin-ui/dist

RUN sed -i 's/\r$//' /app/backend/entrypoint.sh \
    && chmod +x /app/backend/entrypoint.sh \
    && mkdir -p /app/data \
    && chown -R 10001:10001 /app/data /app/model_store

USER 10001:10001
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import os, urllib.request; port = os.environ.get('PORT', '8000'); urllib.request.urlopen(f'http://127.0.0.1:{port}/api/v1/health', timeout=3)"

CMD ["/app/backend/entrypoint.sh"]

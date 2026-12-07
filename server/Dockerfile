# Stage 1: Build React SOC Dashboard
FROM node:20-alpine AS dashboard-build
WORKDIR /build
COPY dashboard/package*.json ./
RUN npm ci
COPY dashboard/ ./
RUN npm run build

# Stage 2: FastAPI Cloud Server + ML Model
FROM python:3.11-slim AS runtime
WORKDIR /app/server

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/server \
    SENTINEL_STATIC_DIR=/app/server/dashboard_dist \
    SENTINEL_MODEL_DIR=/app/server/models

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    && rm -rf /var/lib/apt/lists/*

COPY server/requirements.txt /app/server/requirements.txt
RUN pip install --no-cache-dir -r /app/server/requirements.txt

COPY agent/ /app/agent/
COPY server/ /app/server/
COPY --from=dashboard-build /build/dist /app/server/dashboard_dist

RUN python /app/server/train_model.py --output-dir /app/server/models \
    && chmod +x /app/server/entrypoint.sh

EXPOSE 8000

ENTRYPOINT ["/app/server/entrypoint.sh"]

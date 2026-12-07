#!/usr/bin/env sh
set -eu

if [ ! -f "${SENTINEL_MODEL_DIR:-/app/server/models}/model.pkl" ]; then
  echo "[sentinel-server] Training Random Forest model..."
  python /app/server/train_model.py --output-dir "${SENTINEL_MODEL_DIR:-/app/server/models}"
fi

echo "[sentinel-server] Running database seed..."
python /app/server/seed.py

echo "[sentinel-server] Launching FastAPI server..."
exec uvicorn sentinel_server.main:app --host "${SENTINEL_HOST:-0.0.0.0}" --port "${SENTINEL_PORT:-8000}"

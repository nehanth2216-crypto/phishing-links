#!/bin/sh
set -eu

cd /app
alembic -c backend/alembic.ini upgrade head

if [ ! -f /app/model_store/active.json ]; then
  python scripts/generate_seed_dataset.py
  python scripts/train_initial.py
fi

exec uvicorn app.main:app --app-dir /app/backend --host 0.0.0.0 --port "${PORT:-8000}" --workers 1

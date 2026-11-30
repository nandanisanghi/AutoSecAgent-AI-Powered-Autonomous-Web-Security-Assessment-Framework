#!/usr/bin/env bash
# One-time local setup on Linux/macOS. Run from the repository root: bash scripts/setup.sh
set -euo pipefail
cd "$(dirname "$0")/.."
[ -f .env ] || { cp .env.example .env; echo "Created .env from .env.example"; }

echo "== Backend"
python3.12 -m venv backend/.venv 2>/dev/null || python3 -m venv backend/.venv
backend/.venv/bin/pip install -r backend/requirements-dev.txt
backend/.venv/bin/python -m playwright install --with-deps chromium || backend/.venv/bin/python -m playwright install chromium

echo "== Frontend"
(cd frontend && npm install --no-audit --no-fund)

cat <<'MSG'
Setup complete. In three terminals run:
  backend/.venv/bin/python lab/vulnerable_demo_app/app.py
  backend/.venv/bin/python -m uvicorn app.main:app --app-dir backend --port 8700
  (cd frontend && npm run dev)
MSG

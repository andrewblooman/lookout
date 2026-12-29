#!/usr/bin/env bash
# Run Lookout without Docker (Linux, macOS).
#
#   scripts/dev.sh setup      create backend/.venv and install backend and frontend dependencies
#   scripts/dev.sh backend    API on http://127.0.0.1:8000 (migrates the database on start)
#   scripts/dev.sh frontend   UI on http://127.0.0.1:3000
#   scripts/dev.sh ingest     run due feeds once (pass --force, --feed NAME, --list)
#   scripts/dev.sh key NAME   issue an admin API key
#   scripts/dev.sh test       backend tests (set LOOKOUT_DB_TESTS=1 to include database tests)
#
# Settings come from backend/.env (see .env.example). Package mirrors are honoured through
# PIP_INDEX_URL and NPM_CONFIG_REGISTRY in your environment, as pip and npm read them.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PY="${PYTHON:-python3}"
VENV="$ROOT/backend/.venv"

run_py() { (cd "$ROOT/backend" && "$VENV/bin/python" "$@"); }

case "${1:-}" in
  setup)
    [ -d "$VENV" ] || "$PY" -m venv "$VENV"
    "$VENV/bin/python" -m pip install --upgrade pip
    "$VENV/bin/python" -m pip install -r "$ROOT/backend/requirements.txt"
    (cd "$ROOT/frontend" && npm ci --legacy-peer-deps)
    [ -f "$ROOT/backend/.env" ] || echo "Next: create backend/.env with DATABASE_URL (see .env.example)."
    ;;
  backend)  run_py -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload --no-proxy-headers ;;
  frontend) (cd "$ROOT/frontend" && NEXT_PUBLIC_API_URL="${NEXT_PUBLIC_API_URL:-http://127.0.0.1:8000}" npm run dev) ;;
  ingest)   shift; run_py -m app.ingest "$@" ;;
  key)      run_py -m app.keys create "${2:?name}" --role admin ;;
  test)     run_py tests/run.py ;;
  *) sed -n '2,13p' "$0"; exit 1 ;;
esac

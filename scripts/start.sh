#!/usr/bin/env bash
# Starts the API (port 8000) and the web app (port 3000). Ctrl+C stops both.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
[ -d "$ROOT/backend/.venv" ] && [ -d "$ROOT/frontend/node_modules" ] || bash "$ROOT/scripts/setup.sh"

cd "$ROOT/backend"
.venv/bin/uvicorn app.main:app --host 0.0.0.0 --port 8000 > /tmp/phishguard-api.log 2>&1 &
API_PID=$!
cd "$ROOT/frontend"
npm run dev -- --hostname 0.0.0.0 --port 3000 > /tmp/phishguard-web.log 2>&1 &
WEB_PID=$!
trap 'kill $API_PID $WEB_PID 2>/dev/null' EXIT INT TERM

for _ in $(seq 1 60); do
  curl -sf http://127.0.0.1:8000/api/health >/dev/null && curl -sf -o /dev/null http://127.0.0.1:3000/ && break
  sleep 1
done

USER_LINE=$(grep -E '^PHISHGUARD_ANALYST_(USERNAME|PASSWORD)=' "$ROOT/backend/.env" 2>/dev/null | sed 's/^PHISHGUARD_ANALYST_/  /')
if [ -n "${CODESPACE_NAME:-}" ]; then
  APP_URL="https://${CODESPACE_NAME}-3000.${GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN:-app.github.dev}"
else
  APP_URL="http://localhost:3000"
fi
cat <<MSG

  PhishGuard-India is running
  App:        $APP_URL
  Analyst:    $APP_URL/analyst
$USER_LINE
  API docs:   http://localhost:8000/docs
  Logs:       /tmp/phishguard-api.log, /tmp/phishguard-web.log

MSG
wait

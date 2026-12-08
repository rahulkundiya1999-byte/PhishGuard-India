#!/usr/bin/env bash
# One-time setup: installs backend and frontend dependencies and creates backend/.env with a random analyst password.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

echo "==> Backend dependencies"
cd "$ROOT/backend"
python3 -m venv .venv
.venv/bin/pip install --quiet --upgrade pip
.venv/bin/pip install --quiet -r requirements.txt

if [ ! -f .env ]; then
  PASS="$(python3 -c 'import secrets; print(secrets.token_urlsafe(12))')"
  KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
  sed -e "s|^PHISHGUARD_ANALYST_PASSWORD=.*|PHISHGUARD_ANALYST_PASSWORD=$PASS|" \
      -e "s|^PHISHGUARD_SECRET_KEY=.*|PHISHGUARD_SECRET_KEY=$KEY|" .env.example > .env
  echo "==> Created backend/.env (analyst user: analyst, password: $PASS)"
fi

echo "==> Frontend dependencies"
cd "$ROOT/frontend"
npm ci --no-audit --no-fund
[ -f .env.local ] || cp .env.example .env.local
echo "==> Setup done. Run: bash scripts/start.sh"

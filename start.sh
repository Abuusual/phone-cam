#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

if [ ! -d ".venv" ]; then
  echo "Creating Python virtual environment..."
  python3 -m venv .venv
fi

# shellcheck disable=SC1091
source .venv/bin/activate

if ! python -c "import aiohttp, cryptography, segno" >/dev/null 2>&1; then
  echo "Installing dependencies..."
  pip install --quiet -r requirements.txt
fi

exec python server.py "$@"

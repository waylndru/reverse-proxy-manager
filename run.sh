#!/bin/bash
set -euo pipefail

if [[ "$EUID" -eq 0 ]]; then
    echo "Do not run the development server as root. Use systemd for production." >&2
    exit 1
fi

cd "$(dirname "$0")"
source venv/bin/activate
exec uvicorn app.main:app --host "${HOST:-127.0.0.1}" --port "${PORT:-8888}" --reload

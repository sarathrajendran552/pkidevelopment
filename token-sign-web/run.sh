#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

if ! command -v uv >/dev/null 2>&1; then
  echo "uv is not installed. Install it from https://docs.astral.sh/uv/ and retry." >&2
  exit 1
fi

exec uv run python app.py --host 127.0.0.1 --port 8000 "$@"

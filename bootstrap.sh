#!/usr/bin/env bash
# Thin wrapper around the cross-platform bootstrap.py (macOS / Linux).
set -euo pipefail
cd "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if command -v python3 >/dev/null 2>&1; then
  exec python3 bootstrap.py
elif command -v python >/dev/null 2>&1; then
  exec python bootstrap.py
else
  echo "Python 3.12+ is required but was not found on PATH." >&2
  exit 1
fi

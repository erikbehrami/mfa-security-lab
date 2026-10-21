#!/usr/bin/env bash
set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$PROJECT_ROOT"

mkdir -p .tools .runtime artifacts/results
touch artifacts/results/.gitkeep .runtime/.mfa-lab-runtime

if ! command -v python3 >/dev/null 2>&1; then
  echo "Python 3.12+ is required." >&2
  exit 1
fi

python3 - <<'PY'
import sys
if sys.version_info < (3, 12):
    raise SystemExit("Python 3.12+ is required")
PY

if [ ! -d .venv ]; then
  python3 -m venv .venv
fi

.venv/bin/python -m pip install --upgrade pip setuptools wheel
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m pip install -e .

SYSTEM_NODE="$(command -v node || true)"
USE_SYSTEM_NODE=0
if [ -n "$SYSTEM_NODE" ]; then
  if "$SYSTEM_NODE" -e 'process.exit(Number(process.versions.node.split(".")[0]) >= 24 ? 0 : 1)'; then
    USE_SYSTEM_NODE=1
  fi
fi

mkdir -p .tools/node/bin
if [ "$USE_SYSTEM_NODE" -eq 1 ]; then
  ln -sfn "$(command -v node)" .tools/node/bin/node
  ln -sfn "$(command -v npm)" .tools/node/bin/npm
  if command -v npx >/dev/null 2>&1; then
    ln -sfn "$(command -v npx)" .tools/node/bin/npx
  fi
else
  NODE_VERSION="24.22.1"
  ARCH="$(uname -m)"
  case "$ARCH" in
    x86_64) NODE_ARCH="x64" ;;
    aarch64|arm64) NODE_ARCH="arm64" ;;
    *) echo "Unsupported architecture: $ARCH" >&2; exit 1 ;;
  esac
  ARCHIVE="node-v${NODE_VERSION}-linux-${NODE_ARCH}.tar.xz"
  URL="https://nodejs.org/dist/v${NODE_VERSION}/${ARCHIVE}"
  TEMP_DIR="$(mktemp -d)"
  trap 'rm -rf "$TEMP_DIR"' EXIT
  curl -fsSL "$URL" -o "$TEMP_DIR/$ARCHIVE"
  tar -xJf "$TEMP_DIR/$ARCHIVE" -C "$TEMP_DIR"
  rm -rf .tools/node
  mv "$TEMP_DIR/node-v${NODE_VERSION}-linux-${NODE_ARCH}" .tools/node
fi

PATH="$PROJECT_ROOT/.tools/node/bin:$PATH"
cd frontend
if [ -f package-lock.json ]; then
  "$PROJECT_ROOT/.tools/node/bin/npm" ci
else
  "$PROJECT_ROOT/.tools/node/bin/npm" install
fi
cd "$PROJECT_ROOT"

PG_BIN=""
if command -v initdb >/dev/null 2>&1; then
  PG_BIN="$(dirname "$(command -v initdb)")"
else
  PG_BIN="$(find /usr/lib/postgresql -maxdepth 3 -type f -name initdb -printf '%h\n' 2>/dev/null | sort -V | tail -1 || true)"
fi
if [ -z "$PG_BIN" ] || [ ! -x "$PG_BIN/initdb" ]; then
  echo "PostgreSQL server binaries (initdb, pg_ctl, createdb) are required." >&2
  echo "Install PostgreSQL 16 locally, then rerun bootstrap." >&2
  exit 1
fi

cat > .env.local <<EOF
MFA_LAB_ROOT=$PROJECT_ROOT
MFA_LAB_DATABASE_URL=postgresql+psycopg://mfa_lab_owner@/mfa_lab?host=$PROJECT_ROOT/.runtime/pgsocket&port=55432
MFA_LAB_PG_BIN=$PG_BIN
MFA_LAB_PG_PORT=55432
MFA_LAB_RP_ORIGIN=http://rp.localhost:8000
MFA_LAB_RP_ID=rp.localhost
MFA_LAB_LAB_SECRET=local-lab-only-secret
MFA_LAB_PROFILE=baseline-weak
EOF
chmod 600 .env.local

echo
echo "Bootstrap complete. Next commands:"
echo "  task build"
echo "  task start"
echo "  task stop"
echo "  task run    # optional foreground mode"
echo "  task clean"


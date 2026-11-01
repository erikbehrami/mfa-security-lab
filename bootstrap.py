#!/usr/bin/env python3
"""Cross-platform bootstrap for the MFA Security Lab (Windows / macOS / Linux).

Creates the Python virtualenv, installs backend and frontend dependencies, and
writes a local .env.local. The default database is a local SQLite file, so no
PostgreSQL installation is required.

Usage:
    python bootstrap.py          # or:  py -3.12 bootstrap.py   (Windows)
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
IS_WIN = sys.platform == "win32"
VENV = ROOT / ".venv"
VENV_PY = VENV / ("Scripts/python.exe" if IS_WIN else "bin/python")


def step(msg: str) -> None:
    print(f"\n==> {msg}")


def run(cmd: list[str], cwd: Path | None = None) -> None:
    print("    $", " ".join(cmd))
    subprocess.run(cmd, cwd=cwd or ROOT, check=True)


def main() -> None:
    if sys.version_info < (3, 12):
        raise SystemExit("Python 3.12+ is required.")

    step("Creating directories")
    (ROOT / ".runtime").mkdir(parents=True, exist_ok=True)
    (ROOT / ".runtime" / ".mfa-lab-runtime").touch(exist_ok=True)

    step("Creating virtualenv")
    if not VENV_PY.exists():
        run([sys.executable, "-m", "venv", str(VENV)])

    step("Installing backend dependencies")
    run([str(VENV_PY), "-m", "pip", "install", "--upgrade", "pip", "setuptools", "wheel"])
    run([str(VENV_PY), "-m", "pip", "install", "-r", "requirements.txt"])
    run([str(VENV_PY), "-m", "pip", "install", "-e", "."])

    step("Installing frontend dependencies")
    npm = shutil.which("npm")
    node = shutil.which("node")
    if not npm or not node:
        print("    ! Node.js (with npm) was not found on PATH.")
        print("      Install Node 22+ from https://nodejs.org and re-run bootstrap,")
        print("      or run the backend only.")
    else:
        ver = subprocess.run([node, "--version"], capture_output=True, text=True).stdout.strip()
        print(f"    Node {ver}")
        frontend = ROOT / "frontend"
        try:
            run([npm, "install", "--no-fund", "--no-audit"], cwd=frontend)
        except subprocess.CalledProcessError:
            print("    ! npm install failed (older npm peer-resolution bug); retrying.")
            run([npm, "install", "--no-fund", "--no-audit", "--legacy-peer-deps"], cwd=frontend)
        step("Building frontend (so the servers can serve the UI)")
        run([npm, "run", "build"], cwd=frontend)

    step("Writing .env.local")
    env_local = ROOT / ".env.local"
    if env_local.exists():
        print("    .env.local already exists; leaving it unchanged.")
    else:
        env_local.write_text(
            f"MFA_LAB_ROOT={ROOT}\n"
            "MFA_LAB_LAB_SECRET=local-lab-only-secret\n"
            "MFA_LAB_PROFILE=baseline-weak\n"
            "# Default database is SQLite under .runtime (no install needed).\n"
            "# To use PostgreSQL instead, set e.g.:\n"
            "# MFA_LAB_DATABASE_URL=postgresql+psycopg://mfa_lab_owner@127.0.0.1:55432/mfa_lab\n"
            "# MFA_LAB_PG_BIN=/usr/lib/postgresql/16/bin\n",
            encoding="utf-8",
        )

    py = ".venv\\Scripts\\python" if IS_WIN else ".venv/bin/python"
    print("\nBootstrap complete. Next:")
    print(f"  {py} scripts/run.py      # start the lab (Ctrl+C to stop)")
    print("  ...then open http://rp.localhost:8000 (Target) and http://lab.localhost:8001 (Lab)")
    print("Or, if you have `task` installed:  task build  &&  task start")


if __name__ == "__main__":
    main()

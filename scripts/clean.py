#!/usr/bin/env python3
"""Stop the lab and remove runtime/build artifacts (Windows / macOS / Linux)."""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import _common as c  # noqa: E402


def _safe() -> None:
    if not c.SENTINEL.exists():
        raise SystemExit("Refusing to clean: runtime sentinel is missing.")
    if c.RUNTIME.resolve().parent != c.ROOT.resolve() or c.RUNTIME.name != ".runtime":
        raise SystemExit("Refusing to clean: invalid runtime path.")


def _stop_postgres() -> None:
    env = c.load_env()
    pg_bin = Path(env.get("MFA_LAB_PG_BIN", ""))
    pgdata = c.RUNTIME / "postgres"
    exe = ".exe" if sys.platform == "win32" else ""
    pg_ctl = pg_bin / f"pg_ctl{exe}"
    if (pgdata / "PG_VERSION").exists() and pg_ctl.exists():
        subprocess.run([str(pg_ctl), "-D", str(pgdata), "stop", "-m", "immediate"],
                       cwd=c.ROOT, env=env, check=False)


def main() -> None:
    _safe()
    supervisor = c.find_supervisor()
    if supervisor is not None:
        c.terminate_tree(supervisor)
    _stop_postgres()

    for target in (c.RUNTIME / "postgres", c.RUNTIME / "pgsocket", c.PIDS, c.LOGS,
                   c.ROOT / "frontend" / "dist"):
        if target.exists():
            shutil.rmtree(target, ignore_errors=True)
    for leftover in c.RUNTIME.glob("mfa_lab.db*"):  # .db, .db-wal, .db-shm
        leftover.unlink(missing_ok=True)
    for cache in c.ROOT.rglob("__pycache__"):
        if ".venv" not in cache.parts:
            shutil.rmtree(cache, ignore_errors=True)

    print("Database and build/runtime artifacts removed.")


if __name__ == "__main__":
    main()

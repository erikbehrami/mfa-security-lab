#!/usr/bin/env python3
"""Foreground supervisor for the MFA Security Lab (Windows / macOS / Linux).

Starts the Target app (port 8000) and the Security Lab (port 8001). The default
database is a local SQLite file under ``.runtime`` so no external services are
required. Set ``MFA_LAB_DATABASE_URL`` to a ``postgresql+psycopg://`` URL to use
PostgreSQL instead (its server binaries must be installed).

Run directly for a foreground session (Ctrl+C to stop):

    .venv/Scripts/python scripts/run.py      # Windows
    .venv/bin/python scripts/run.py          # macOS / Linux
"""
from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import _common as c  # noqa: E402

SERVICES = (
    ("rp_app", "mfa_lab.apps:rp_app", "8000"),
    ("lab_app", "mfa_lab.apps:lab_app", "8001"),
)

children: list[subprocess.Popen[bytes]] = []
_postgres_dir: Path | None = None
_stopped = False


def _run(cmd: list[str], env: dict[str, str], *, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=c.ROOT, env=env, check=check, stdout=subprocess.PIPE)


def _init_sqlite(env: dict[str, str]) -> None:
    # Create tables in-process; create_all is idempotent and backend-agnostic.
    from mfa_lab import models  # noqa: F401
    from mfa_lab.database import Base, engine

    Base.metadata.create_all(engine)


def _init_postgres(env: dict[str, str]) -> None:
    global _postgres_dir
    pg_bin = Path(env.get("MFA_LAB_PG_BIN", str(c.ROOT)))
    port = env.get("MFA_LAB_PG_PORT", "55432")
    pgdata = c.RUNTIME / "postgres"
    exe = ".exe" if sys.platform == "win32" else ""

    def pg(tool: str) -> str:
        return str(pg_bin / f"{tool}{exe}")

    if not (pgdata / "PG_VERSION").exists():
        _run([pg("initdb"), "-D", str(pgdata), "--username=mfa_lab_owner",
              "--auth=trust", "--encoding=UTF8", "--no-locale"], env)
    status = _run([pg("pg_ctl"), "-D", str(pgdata), "status"], env, check=False)
    if status.returncode != 0:
        _run([pg("pg_ctl"), "-D", str(pgdata), "-l", str(c.LOGS / "postgres.log"),
              "-o", f"-p {port} -h 127.0.0.1", "start", "-w"], env)
    _postgres_dir = pgdata
    exists = _run([pg("psql"), "-h", "127.0.0.1", "-p", port, "-U", "mfa_lab_owner",
                   "-d", "postgres", "-tAc",
                   "SELECT 1 FROM pg_database WHERE datname='mfa_lab'"], env, check=False)
    if exists.stdout.decode().strip() != "1":
        _run([pg("createdb"), "-h", "127.0.0.1", "-p", port, "-U", "mfa_lab_owner",
              "mfa_lab"], env)
    _run([str(c.venv_python()), "-m", "alembic", "upgrade", "head"], env)


def initialize_database(env: dict[str, str]) -> None:
    from mfa_lab.settings import get_settings

    if get_settings().database_url.startswith("postgresql"):
        _init_postgres(env)
    else:
        _init_sqlite(env)
    from mfa_lab.seed import seed

    seed()


def stop(*_args: object) -> None:
    global _stopped
    if _stopped:
        return
    _stopped = True
    for child in reversed(children):
        if child.poll() is None:
            child.terminate()
    deadline = time.time() + 6
    for child in reversed(children):
        if child.poll() is None:
            try:
                child.wait(timeout=max(0.1, deadline - time.time()))
            except subprocess.TimeoutExpired:
                child.kill()
    if _postgres_dir is not None:
        env = c.load_env()
        pg_bin = Path(env.get("MFA_LAB_PG_BIN", str(c.ROOT)))
        exe = ".exe" if sys.platform == "win32" else ""
        subprocess.run([str(pg_bin / f"pg_ctl{exe}"), "-D", str(_postgres_dir),
                        "stop", "-m", "fast", "-w"], cwd=c.ROOT, env=env, check=False)
    if c.SUPERVISOR_PID.exists():
        try:
            if int(c.SUPERVISOR_PID.read_text().strip()) == os.getpid():
                c.SUPERVISOR_PID.unlink()
        except (ValueError, OSError):
            pass


def main() -> None:
    c.ensure_dirs()
    if c.ports_in_use():
        raise SystemExit("MFA Security Lab (or another service) is already using port "
                         "8000/8001. Stop it first (task stop).")

    env = c.load_env()
    initialize_database(env)
    c.SUPERVISOR_PID.write_text(str(os.getpid()))

    import atexit

    atexit.register(stop)
    signal.signal(signal.SIGINT, lambda *_: (stop(), sys.exit(0)))
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, lambda *_: (stop(), sys.exit(0)))

    for name, app, port in SERVICES:
        log = (c.LOGS / f"{name}.log").open("ab")
        children.append(subprocess.Popen(
            [str(c.venv_python()), "-m", "uvicorn", app,
             "--host", "127.0.0.1", "--port", port, "--no-access-log"],
            cwd=c.ROOT, env=env, stdout=log, stderr=subprocess.STDOUT,
        ))

    print()
    print("MFA Security Lab is running locally:")
    print("  Target:  http://rp.localhost:8000   (or http://127.0.0.1:8000)")
    print("  Lab:     http://lab.localhost:8001   (or http://127.0.0.1:8001)")
    print("Stop with Ctrl+C, or from another terminal: task stop")
    print()

    try:
        while True:
            for child in children:
                code = child.poll()
                if code is not None:
                    raise RuntimeError(f"A service exited unexpectedly with code {code}. "
                                       f"See {c.LOGS}.")
            time.sleep(0.5)
    finally:
        stop()


if __name__ == "__main__":
    main()

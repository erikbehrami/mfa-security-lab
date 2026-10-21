#!/usr/bin/env python3
import os
import shutil
import signal
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = (ROOT / ".runtime").resolve()
SENTINEL = RUNTIME / ".mfa-lab-runtime"
PIDS = RUNTIME / "pids"
ENV_FILE = ROOT / ".env.local"


def load_env() -> dict[str, str]:
    env = os.environ.copy()
    if ENV_FILE.exists():
        for line in ENV_FILE.read_text().splitlines():
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                env[key] = value
    return env


def safe_runtime() -> None:
    if not SENTINEL.exists():
        raise SystemExit("Refusing to clean: runtime sentinel is missing")
    if RUNTIME.parent != ROOT.resolve() or RUNTIME.name != ".runtime":
        raise SystemExit("Refusing to clean: invalid runtime path")


def stop_supervisor() -> None:
    pid_file = PIDS / "supervisor.pid"
    if not pid_file.exists():
        return
    try:
        pid = int(pid_file.read_text().strip())
        command = Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\0", b" ").decode()
        if "scripts/run.py" in command:
            os.kill(pid, signal.SIGTERM)
            for _ in range(50):
                if not Path(f"/proc/{pid}").exists():
                    break
                time.sleep(0.1)
    except (ValueError, FileNotFoundError, ProcessLookupError):
        pass


def stop_postgres(env: dict[str, str]) -> None:
    pg_bin = Path(env.get("MFA_LAB_PG_BIN", "/usr/lib/postgresql/16/bin"))
    pg_data = RUNTIME / "postgres"
    if (pg_data / "PG_VERSION").exists() and (pg_bin / "pg_ctl").exists():
        subprocess.run(
            [str(pg_bin / "pg_ctl"), "-D", str(pg_data), "stop", "-m", "immediate"],
            cwd=ROOT,
            env=env,
            check=False,
        )


def main() -> None:
    safe_runtime()
    env = load_env()
    stop_supervisor()
    stop_postgres(env)

    for target in [
        RUNTIME / "postgres",
        RUNTIME / "pgsocket",
        RUNTIME / "pids",
        RUNTIME / "logs",
        ROOT / "frontend" / "dist",
    ]:
        if target.exists():
            shutil.rmtree(target)

    for cache in ROOT.rglob("__pycache__"):
        if ".venv" not in cache.parts:
            shutil.rmtree(cache)
    print("Private database and build/runtime artifacts removed.")
    print("Scientific results in artifacts/results were preserved.")


if __name__ == "__main__":
    main()

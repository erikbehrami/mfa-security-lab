#!/usr/bin/env python3
import os
import signal
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / ".runtime"
PIDS = RUNTIME / "pids"
PID_FILE = PIDS / "supervisor.pid"
ENV_FILE = ROOT / ".env.local"


def load_env() -> dict[str, str]:
    env = os.environ.copy()
    if ENV_FILE.exists():
        for line in ENV_FILE.read_text().splitlines():
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                env[key] = value
    return env


def _is_supervisor_process(pid: int) -> bool:
    try:
        process = Path(f"/proc/{pid}")
        command = (process / "cmdline").read_bytes().replace(b"\0", b" ").decode()
        working_directory = (process / "cwd").resolve()
        return "scripts/run.py" in command and working_directory == ROOT
    except (FileNotFoundError, PermissionError):
        return False


def validated_supervisor_pid() -> int | None:
    if PID_FILE.exists():
        try:
            pid = int(PID_FILE.read_text().strip())
            if _is_supervisor_process(pid):
                return pid
        except ValueError:
            pass
    PID_FILE.unlink(missing_ok=True)
    for process in Path("/proc").iterdir():
        if process.name.isdigit():
            pid = int(process.name)
            if _is_supervisor_process(pid):
                PID_FILE.write_text(process.name)
                return pid
    return None


def stop_supervisor() -> bool:
    pid = validated_supervisor_pid()
    if pid is None:
        return False
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        PID_FILE.unlink(missing_ok=True)
        return False

    for _ in range(120):
        if not Path(f"/proc/{pid}").exists():
            PID_FILE.unlink(missing_ok=True)
            return True
        time.sleep(0.1)
    raise SystemExit(
        "The local supervisor did not stop within 12 seconds. "
        "Run task stop again or inspect .runtime/logs/supervisor.log."
    )


def stop_private_postgres(env: dict[str, str]) -> bool:
    pg_bin = Path(env.get("MFA_LAB_PG_BIN", "/usr/lib/postgresql/16/bin"))
    pg_data = RUNTIME / "postgres"
    pg_ctl = pg_bin / "pg_ctl"
    if not (pg_data / "PG_VERSION").exists() or not pg_ctl.exists():
        return False

    status = subprocess.run(
        [str(pg_ctl), "-D", str(pg_data), "status"],
        cwd=ROOT,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    if status.returncode != 0:
        return False
    subprocess.run(
        [str(pg_ctl), "-D", str(pg_data), "stop", "-m", "fast", "-w"],
        cwd=ROOT,
        env=env,
        check=True,
    )
    return True


def main() -> None:
    env = load_env()
    supervisor_stopped = stop_supervisor()
    postgres_stopped = stop_private_postgres(env)
    if supervisor_stopped or postgres_stopped:
        print("MFA Security Lab stopped. The private database was preserved.")
    else:
        print("MFA Security Lab is already stopped.")


if __name__ == "__main__":
    main()

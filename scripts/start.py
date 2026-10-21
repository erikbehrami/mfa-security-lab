#!/usr/bin/env python3
import os
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / ".runtime"
PIDS = RUNTIME / "pids"
LOGS = RUNTIME / "logs"
SENTINEL = RUNTIME / ".mfa-lab-runtime"
PID_FILE = PIDS / "supervisor.pid"
LOG_FILE = LOGS / "supervisor.log"
HEALTH_URLS = (
    "http://rp.localhost:8000/api/health",
    "http://lab.localhost:8001/api/lab/health",
)


def _is_supervisor_process(pid: int) -> bool:
    try:
        process = Path(f"/proc/{pid}")
        command = (process / "cmdline").read_bytes().replace(b"\0", b" ").decode()
        working_directory = (process / "cwd").resolve()
        return "scripts/run.py" in command and working_directory == ROOT
    except (FileNotFoundError, PermissionError):
        return False


def supervisor_is_active() -> bool:
    if PID_FILE.exists():
        try:
            pid = int(PID_FILE.read_text().strip())
            if _is_supervisor_process(pid):
                return True
        except ValueError:
            pass
    for process in Path("/proc").iterdir():
        if process.name.isdigit() and _is_supervisor_process(int(process.name)):
            PID_FILE.write_text(process.name)
            return True
    return False


def services_are_ready() -> bool:
    for url in HEALTH_URLS:
        try:
            request = urllib.request.Request(url, headers={"Accept": "application/json"})
            with urllib.request.urlopen(request, timeout=0.4) as response:
                if response.status != 200:
                    return False
        except (OSError, urllib.error.URLError):
            return False
    return True


def log_tail(lines: int = 30) -> str:
    if not LOG_FILE.exists():
        return "No supervisor log was created."
    return "\n".join(LOG_FILE.read_text(errors="replace").splitlines()[-lines:])


def main() -> None:
    RUNTIME.mkdir(exist_ok=True)
    PIDS.mkdir(exist_ok=True)
    LOGS.mkdir(exist_ok=True)
    SENTINEL.touch(exist_ok=True)

    if supervisor_is_active():
        print("MFA Security Lab is already running.")
        print("Use: task stop")
        return
    PID_FILE.unlink(missing_ok=True)

    env = os.environ.copy()
    env["PYTHONUNBUFFERED"] = "1"
    with LOG_FILE.open("ab") as log:
        child = subprocess.Popen(
            [str(ROOT / ".venv/bin/python"), "scripts/run.py"],
            cwd=ROOT,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )

    for _ in range(300):
        if child.poll() is not None:
            raise SystemExit(
                f"Lab startup failed with exit code {child.returncode}.\n{log_tail()}"
            )
        if supervisor_is_active() and services_are_ready():
            print("MFA Security Lab started in the background.")
            print("  Target:  http://rp.localhost:8000")
            print("  Lab:     http://lab.localhost:8001")
            print("Stop with: task stop")
            return
        time.sleep(0.1)

    child.terminate()
    raise SystemExit(f"Timed out waiting for local services.\n{log_tail()}")


if __name__ == "__main__":
    main()

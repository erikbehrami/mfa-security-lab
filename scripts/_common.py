"""Cross-platform helpers shared by the lab's runtime scripts.

These replace the previous Linux-only machinery (``fcntl`` locking and ``/proc``
process inspection) so the lab starts and stops identically on Windows, macOS,
and Linux.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

import psutil

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / ".runtime"
LOGS = RUNTIME / "logs"
PIDS = RUNTIME / "pids"
SENTINEL = RUNTIME / ".mfa-lab-runtime"
SUPERVISOR_PID = PIDS / "supervisor.pid"
ENV_FILE = ROOT / ".env.local"

def venv_python() -> Path:
    """Path to the project virtualenv interpreter for the current OS."""
    if sys.platform == "win32":
        candidate = ROOT / ".venv" / "Scripts" / "python.exe"
    else:
        candidate = ROOT / ".venv" / "bin" / "python"
    return candidate


def ensure_dirs() -> None:
    RUNTIME.mkdir(exist_ok=True)
    LOGS.mkdir(exist_ok=True)
    PIDS.mkdir(exist_ok=True)
    SENTINEL.touch(exist_ok=True)


def load_env() -> dict[str, str]:
    env = os.environ.copy()
    if ENV_FILE.exists():
        for line in ENV_FILE.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                env[key.strip()] = value.strip()
    env["PYTHONPATH"] = str(ROOT / "backend")
    env["PYTHONUNBUFFERED"] = "1"
    return env


def ports_in_use(ports: tuple[int, ...] = (8000, 8001)) -> bool:
    """True if any lab port is already bound on loopback (i.e. lab is running)."""
    import socket

    for port in ports:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind(("127.0.0.1", port))
            except OSError:
                return True
    return False


def _cmdline(proc: psutil.Process) -> str:
    try:
        return " ".join(proc.cmdline())
    except (psutil.Error, OSError):
        return ""


def _pid_file_supervisor() -> psutil.Process | None:
    """The supervisor named by the PID file, if it is still that process."""
    if not SUPERVISOR_PID.exists():
        return None
    try:
        pid = int(SUPERVISOR_PID.read_text().strip())
        proc = psutil.Process(pid)
    except (ValueError, psutil.NoSuchProcess, OSError):
        return None
    return proc if proc.is_running() and "run.py" in _cmdline(proc) else None


def find_supervisor() -> psutil.Process | None:
    """Return the running supervisor process, if any (cross-platform)."""
    proc = _pid_file_supervisor()
    if proc is not None:
        return proc
    marker = ROOT.name  # e.g. "mfa-security-lab"
    for candidate in psutil.process_iter():
        cmdline = _cmdline(candidate)
        if "run.py" in cmdline and marker in cmdline:
            try:
                SUPERVISOR_PID.write_text(str(candidate.pid))
            except OSError:
                pass
            return candidate
    SUPERVISOR_PID.unlink(missing_ok=True)
    return None


def terminate_tree(proc: psutil.Process, timeout: float = 10.0) -> None:
    """Terminate a process and all of its children, cross-platform."""
    try:
        children = proc.children(recursive=True)
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        children = []
    targets = [*children, proc]
    for target in targets:
        try:
            target.terminate()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
    _, alive = psutil.wait_procs(targets, timeout=timeout)
    for target in alive:
        try:
            target.kill()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass

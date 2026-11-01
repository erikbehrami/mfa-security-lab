#!/usr/bin/env python3
"""Start the lab in the background (Windows / macOS / Linux)."""
from __future__ import annotations

import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import _common as c  # noqa: E402

HEALTH_URLS = (
    "http://127.0.0.1:8000/api/health",
    "http://127.0.0.1:8001/api/lab/health",
)


def services_ready() -> bool:
    for url in HEALTH_URLS:
        try:
            with urllib.request.urlopen(url, timeout=0.5) as response:
                if response.status != 200:
                    return False
        except (OSError, urllib.error.URLError):
            return False
    return True


def main() -> None:
    c.ensure_dirs()
    if c.ports_in_use() or c.find_supervisor() is not None:
        print("MFA Security Lab is already running. Use: task stop")
        return

    log = (c.LOGS / "supervisor.log").open("ab")
    kwargs: dict = {"cwd": c.ROOT, "env": c.load_env(), "stdout": log,
                    "stderr": subprocess.STDOUT, "stdin": subprocess.DEVNULL}
    if sys.platform == "win32":
        kwargs["creationflags"] = (
            subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.DETACHED_PROCESS
        )
    else:
        kwargs["start_new_session"] = True

    child = subprocess.Popen([str(c.venv_python()), str(c.ROOT / "scripts" / "run.py")], **kwargs)

    for _ in range(600):
        if child.poll() is not None:
            tail = ""
            if (c.LOGS / "supervisor.log").exists():
                tail = "\n".join(
                    (c.LOGS / "supervisor.log").read_text(errors="replace").splitlines()[-30:]
                )
            raise SystemExit(f"Lab startup failed (exit {child.returncode}).\n{tail}")
        if services_ready():
            print("MFA Security Lab started in the background.")
            print("  Target:  http://rp.localhost:8000")
            print("  Lab:     http://lab.localhost:8001")
            print("Stop with: task stop")
            return
        time.sleep(0.1)

    raise SystemExit("Timed out waiting for local services. See .runtime/logs/.")


if __name__ == "__main__":
    main()

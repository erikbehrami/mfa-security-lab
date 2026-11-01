#!/usr/bin/env python3
"""Stop the background lab, preserving the database (Windows / macOS / Linux)."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import _common as c  # noqa: E402


def main() -> None:
    supervisor = c.find_supervisor()
    if supervisor is None:
        print("MFA Security Lab is already stopped.")
        return
    c.terminate_tree(supervisor)
    c.SUPERVISOR_PID.unlink(missing_ok=True)
    print("MFA Security Lab stopped. The database was preserved.")


if __name__ == "__main__":
    main()

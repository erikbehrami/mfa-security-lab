#!/usr/bin/env python3
import atexit
import fcntl
import os
import signal
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / ".runtime"
PGDATA = RUNTIME / "postgres"
PGSOCKET = RUNTIME / "pgsocket"
LOGS = RUNTIME / "logs"
PIDS = RUNTIME / "pids"
ENV_FILE = ROOT / ".env.local"
SENTINEL = RUNTIME / ".mfa-lab-runtime"


def load_env() -> dict[str, str]:
    env = os.environ.copy()
    for line in ENV_FILE.read_text().splitlines():
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            env[key] = value
    env["PYTHONPATH"] = str(ROOT / "backend")
    return env

stopped = False

ENV = load_env()
PG_BIN = Path(ENV["MFA_LAB_PG_BIN"])
PG_PORT = ENV.get("MFA_LAB_PG_PORT", "55432")
children: list[subprocess.Popen[bytes]] = []
postgres_started = False
supervisor_lock: object | None = None


def run(command: list[str], *, check: bool = True) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        command, cwd=ROOT, env=ENV, check=check, stdout=subprocess.PIPE
    )


def postgres_is_active() -> bool:
    if not (PGDATA / "PG_VERSION").exists():
        return False
    status = run(
        [str(PG_BIN / "pg_ctl"), "-D", str(PGDATA), "status"],
        check=False,
    )
    return status.returncode == 0


def start_postgres() -> None:
    global postgres_started
    run(
        [
            str(PG_BIN / "pg_ctl"),
            "-D",
            str(PGDATA),
            "-l",
            str(LOGS / "postgres.log"),
            "-o",
            f"-p {PG_PORT} -k {PGSOCKET} -h 127.0.0.1",
            "start",
            "-w",
        ]
    )
    postgres_started = True


def acquire_supervisor_lock() -> None:
    global supervisor_lock
    PIDS.mkdir(parents=True, exist_ok=True)
    lock = (PIDS / "supervisor.lock").open("a+")
    try:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        lock.close()
        raise SystemExit(
            "MFA Security Lab is already running. Stop it first with: task stop"
        ) from None
    supervisor_lock = lock


def initialize_database() -> None:
    global postgres_started
    RUNTIME.mkdir(exist_ok=True)
    LOGS.mkdir(exist_ok=True)
    PIDS.mkdir(exist_ok=True)
    PGSOCKET.mkdir(exist_ok=True)
    SENTINEL.touch(exist_ok=True)

    if not (PGDATA / "PG_VERSION").exists():
        run(
            [
                str(PG_BIN / "initdb"),
                "-D",
                str(PGDATA),
                "--username=mfa_lab_owner",
                "--auth=trust",
                "--encoding=UTF8",
                "--no-locale",
            ]
        )

    if not postgres_is_active():
        start_postgres()

    exists = run(
        [
            str(PG_BIN / "psql"),
            "-h",
            str(PGSOCKET),
            "-p",
            PG_PORT,
            "-U",
            "mfa_lab_owner",
            "-d",
            "postgres",
            "-tAc",
            "SELECT 1 FROM pg_database WHERE datname='mfa_lab'",
        ],
        check=False,
    )
    if exists.stdout.decode().strip() != "1":
        run(
            [
                str(PG_BIN / "createdb"),
                "-h",
                str(PGSOCKET),
                "-p",
                PG_PORT,
                "-U",
                "mfa_lab_owner",
                "mfa_lab",
            ]
        )

    run([str(ROOT / ".venv/bin/python"), "-m", "alembic", "upgrade", "head"])
    seed = run([str(ROOT / ".venv/bin/python"), "-m", "mfa_lab.seed"])
    print(seed.stdout.decode(), end="")


def stop() -> None:
    global stopped
    if stopped:
        return
    stopped = True

    for child in reversed(children):
        if child.poll() is None:
            child.terminate()
    deadline = time.time() + 5
    for child in reversed(children):
        if child.poll() is None:
            try:
                child.wait(timeout=max(0.1, deadline - time.time()))
            except subprocess.TimeoutExpired:
                child.kill()
    if postgres_started:
        run(
            [str(PG_BIN / "pg_ctl"), "-D", str(PGDATA), "stop", "-m", "fast", "-w"],
            check=False,
        )
    pid_file = PIDS / "supervisor.pid"
    if pid_file.exists():
        try:
            owner_pid = int(pid_file.read_text().strip())
        except ValueError:
            owner_pid = None
        if owner_pid == os.getpid():
            pid_file.unlink()


def handle_signal(signum: int, frame: object) -> None:
    del signum, frame
    stop()
    raise SystemExit(0)


def main() -> None:
    acquire_supervisor_lock()
    initialize_database()
    (PIDS / "supervisor.pid").write_text(str(os.getpid()))
    atexit.register(stop)
    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)

    services = [
        ("rp_app", "mfa_lab.apps:rp_app", "8000"),
        ("lab_app", "mfa_lab.apps:lab_app", "8001"),
    ]
    for name, app, port in services:
        log = (LOGS / f"{name}.log").open("ab")
        child = subprocess.Popen(
            [
                str(ROOT / ".venv/bin/python"),
                "-m",
                "uvicorn",
                app,
                "--host",
                "::1",
                "--port",
                port,
                "--no-access-log",
            ],
            cwd=ROOT,
            env=ENV,
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        children.append(child)

    print()
    print("MFA Security Lab is running locally:")
    print("  Target:  http://rp.localhost:8000")
    print("  Lab:     http://lab.localhost:8001")
    print("Stop from another terminal with: task stop")
    print()

    while True:
        for child in children:
            code = child.poll()
            if code is not None:
                raise RuntimeError(f"A service exited unexpectedly with code {code}")
        if not postgres_is_active():
            print("PostgreSQL stopped unexpectedly; restarting the private database.")
            start_postgres()
        time.sleep(0.5)


if __name__ == "__main__":
    main()

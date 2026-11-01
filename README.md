# MFA Security Lab

Authored by Valeza Sutaj

A local security lab for testing and demonstrating how modern MFA flows behave under real-world attack conditions. The project simulates a small identity environment with a relying party, a target app, and a controlled lab that evaluates common authentication weaknesses such as phishing, push fatigue, and weak TOTP handling.

This repository is designed for research, demos, and learning. It focuses on practical security evaluation rather than production deployment, and it keeps everything local so you can safely explore attack paths and mitigation strategies without exposing sensitive infrastructure.

## What the app does

The lab models a realistic authentication flow in which a user interacts with a local target application while a security lab observes and compares different MFA configurations.

It includes:
- a local authentication target app
- a security lab environment for controlled experiments
- baseline and hardened MFA profiles
- TOTP-based login flows
- phishing-style relay scenarios
- MFA push fatigue / repeated notification simulation
- weak TOTP brute-force exploration
- result tracking and export for analysis

The goal is to show how weak MFA adoption patterns fail in practice and how stronger conditions improve security outcomes.

## Why this project exists

The project is meant to answer questions like:
- what happens when MFA is implemented with weak validation rules?
- how do phishing attempts and chained authentication issues bypass protections?
- how does a security lab compare baseline behavior vs hardened behavior?
- how can we teach MFA security concepts in a reproducible local environment?

This is a research and educational lab, not a production identity platform.

## Project structure

- `backend/` — Python backend logic for authentication flows, lab logic, experiments, and session handling
- `frontend/` — local web frontend used to simulate the target app and security lab interface
- `scripts/` — helper scripts for bootstrap, local startup, cleanup, and TOTP generation
- `.env.example` — example environment template for local configuration
- `Taskfile.yml` — common local commands used to build, start, stop, and validate the lab

## Architecture at a glance

The lab combines a local backend service and a web frontend to simulate:
- user login and MFA enrollment flows
- security lab conditions and experiment setup
- protected session validation
- phishing and attack handoff scenarios
- result collection and comparison

By default the backend stores data in a local SQLite file under `.runtime/`, so no database server is required. The frontend presents the lab workflow in a browser. PostgreSQL is optional (see Configuration).

The lab runs on **Windows, macOS, and Linux**.

## Prerequisites

- Python 3.12+
- Node.js 20.19+ (22+ recommended) with npm
- A Chromium-based browser or Firefox (they resolve `*.localhost` to loopback)
- Optional: [`task`](https://taskfile.dev) for the `task ...` shortcuts
- Optional: PostgreSQL 16 binaries, only if you prefer PostgreSQL over SQLite

## Quick start

**Windows (PowerShell), from the project root:**

```powershell
.\bootstrap.ps1                       # or:  py -3.12 bootstrap.py
.venv\Scripts\python scripts\run.py   # start the lab (Ctrl+C to stop)
```

**macOS / Linux:**

```bash
./bootstrap.sh                        # or:  python3 bootstrap.py
.venv/bin/python scripts/run.py       # start the lab (Ctrl+C to stop)
```

Then open:
- Target app: http://rp.localhost:8000
- Security lab: http://lab.localhost:8001

(If `*.localhost` does not resolve in your environment, use http://127.0.0.1:8000 and http://127.0.0.1:8001.)

### With `task` (optional, any OS)

```bash
task bootstrap   # install dependencies
task build       # lint, test, typecheck, build
task start       # start in the background
task stop        # stop
task clean       # stop services and remove runtime and build artifacts
```

## Configuration

The bootstrap step writes a local `.env.local` for you; `.env.example` documents every setting. Important settings:
- `MFA_LAB_ROOT` — project root path
- `MFA_LAB_DATABASE_URL` — leave unset for the default local SQLite file under `.runtime/`; set a `postgresql+psycopg://...` URL to use PostgreSQL instead
- `MFA_LAB_PROFILE` — active security profile (`baseline-weak` or `hardened`)
- `MFA_LAB_LAB_SECRET` — local lab control token / keyed-hash secret

### Using PostgreSQL instead of SQLite (optional)

Install PostgreSQL 16, then set in `.env.local`:

```
MFA_LAB_DATABASE_URL=postgresql+psycopg://mfa_lab_owner@127.0.0.1:55432/mfa_lab
MFA_LAB_PG_BIN=/usr/lib/postgresql/16/bin   # Windows: C:\Program Files\PostgreSQL\16\bin
MFA_LAB_PG_PORT=55432
```

The runtime will provision a private cluster over TCP loopback on first start.

## Useful commands

Without `task`, call the scripts with the virtualenv Python
(`.venv\Scripts\python` on Windows, `.venv/bin/python` on macOS/Linux):

```bash
python bootstrap.py                 # install dependencies, write .env.local, build frontend
.venv/bin/python scripts/run.py     # start all services in the foreground (Ctrl+C to stop)
.venv/bin/python scripts/start.py   # start in the background
.venv/bin/python scripts/stop.py    # stop background services
.venv/bin/python scripts/totp.py    # print the current 4-digit TOTP for the default victim
.venv/bin/python scripts/clean.py   # stop services and remove runtime and build artifacts
```

With `task`: `task bootstrap`, `task build`, `task start`, `task stop`, `task totp -- --secret <BASE32>`, `task clean`.

## Local workflow

The intended flow is:
1. bootstrap the environment
2. start the backend and frontend services
3. interact with the local app and security lab
4. evaluate MFA failures under different conditions
5. compare attack scenarios and mitigation outcomes
6. use the generated results to support demonstrations or analysis

## Security note

This repository is intentionally designed for controlled local experimentation and educational use. It does not represent a production-ready identity system and should only be run in a trusted local environment.

## Summary

The MFA Security Lab is a compact, local authentication research environment for exploring MFA-related weaknesses and mitigations. It helps demonstrate how common patterns like phishing, repeated push prompts, and weak cryptographic validation can compromise user security, while also showing how stronger protective conditions can reduce the risk.

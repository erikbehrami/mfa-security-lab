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
- `artifacts/results/` — local output area for experiment artifacts
- `.env.example` — example environment template for local configuration
- `Taskfile.yml` — common local commands used to build, start, stop, and validate the lab

## Architecture at a glance

The lab combines a local backend service and a web frontend to simulate:
- user login and MFA enrollment flows
- security lab conditions and experiment setup
- protected session validation
- phishing and attack handoff scenarios
- result collection and comparison

The backend uses local configuration values and a PostgreSQL socket setup for the private lab database, while the frontend presents the lab workflow in a browser for demonstration and testing.

## Prerequisites

Before running the project locally, make sure you have:
- Python 3.12+
- PostgreSQL 16 or compatible binaries (`initdb`, `pg_ctl`, `createdb`)
- `task` installed on your system
- a local shell environment with internet access for initial dependency bootstrap

## Quick start

From the project root:

1. Bootstrap the environment:
   ```bash
   ./bootstrap.sh
   ```

2. Validate the project:
   ```bash
   task build
   ```

3. Start the local lab:
   ```bash
   task start
   ```

4. Stop the lab when finished:
   ```bash
   task stop
   ```

5. Clean local runtime state if needed:
   ```bash
   task clean
   ```

## Configuration

Create a local environment file from the example:

```bash
cp .env.example .env.local
```

Update the values for your machine if needed. The bootstrap script creates the local `.env.local` automatically, but you can review and edit it if required.

Important settings include:
- project root path
- database URL and PostgreSQL socket path
- local relying party origin and identifier
- lab secret
- selected security profile

## Useful commands

```bash
# bootstrap project dependencies and local runtime setup
./bootstrap.sh

# run validation checks and type/test/build verification
task build

# start the local lab environment
task start

# stop the lab safely
task stop

# generate TOTP for a synthetic lab user
task totp -- username

# clean runtime artifacts and reset local state
task clean
```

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

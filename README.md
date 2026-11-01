# Security Analysis of Multi-Factor Authentication

## Evaluating Bypass Resistance and Mitigation Strategies

**Authors:** Valëza Sutaj and Erik Behrami
**Institution:** Faculty of Electrical and Computer Engineering (FIEK), University of Prishtina
**Stage:** Phase I — working implementation and preliminary controlled evaluation

MFA Security Lab is a self-hosted testbed for evaluating common multi-factor authentication attacks under reproducible conditions. It contains a synthetic target account, a relying-party application, an attacker/lab application, baseline and hardened security profiles, protected endpoints, event logging, measurements, and CSV export.

All experiments run only on `localhost` against synthetic `.invalid` accounts. No real users, services, credentials, or third-party systems are involved.

## Research problem

The project studies how resistant common MFA flows are to practical bypass techniques and which mitigations reduce the resulting risk.

- **RQ1:** Which bypass techniques succeed against the implemented MFA mechanisms when the surrounding application is held constant?
- **RQ2:** How much attacker effort, time, and user interaction does each bypass require?
- **RQ3:** Which mitigations reduce or eliminate each bypass, and what limitations remain?

The current Phase I implementation evaluates three controlled case studies:

1. real-time TOTP phishing and relay;
2. online enumeration of an intentionally weak four-digit TOTP; and
3. MFA fatigue through repeated push notifications.

## Phase I implementation status

| Proposal item | Phase I status | Evidence |
|---|---|---|
| TOTP authentication | Implemented | Normal password + TOTP login in the Target app |
| Real-time OTP phishing/relay | Implemented | Fake local portal captures and immediately relays the current TOTP |
| Weak TOTP brute force | Implemented | Controlled enumeration of `0000–9999` |
| Push-based MFA fatigue | Implemented | Ten repeated login prompts with a real synthetic victim decision |
| Push number matching | Implemented | Hardened prompt requires a two-digit match instead of blind approval |
| Rate limiting and alerting | Implemented | Five TOTP guesses; three push requests per five minutes; security events |
| Session rotation, expiry, context binding, and step-up | Implemented | Hardened profile and protected endpoints |
| Dedicated session-token theft/replay experiment | Planned for Phase II | Current handoff demonstrates session portability, not independent token theft |
| SMS/email OTP phishing experiment | Planned for Phase II | Mock OOB login exists, but no comparative attack run yet |
| WebAuthn/FIDO2 | Planned for Phase II | Not implemented in this phase |
| Fallback/account-recovery evaluation | Planned for Phase II | Not implemented in this phase |

## Architecture

- **Target / relying party:** `http://rp.localhost:8000`
- **Security lab / attacker simulation:** `http://lab.localhost:8001`
- **Backend:** FastAPI, SQLAlchemy, Alembic
- **Frontend:** React, TypeScript, Vite
- **Storage:** local SQLite by default; optional project-local PostgreSQL
- **Synthetic account:** `victim@mfa-lab.invalid`

The Target issues an authenticated session only after successful MFA. A run is counted as a bypass only when the attacker client receives the target identity from `/api/protected/basic`; merely submitting a code is not sufficient.

## Security conditions

| Control | Baseline weak | Hardened |
|---|---:|---:|
| TOTP attempt limit | Unlimited | 5 guesses |
| OTP single use / reuse detection | No | Yes |
| Push request limit | Unlimited | 3 per 5 minutes |
| One active push challenge | No | Yes |
| Push number matching | No | Yes |
| Anomaly alerting | No | Yes |
| Session rotation after MFA | No | Yes |
| Session context binding | No | Yes |
| Shorter idle/absolute lifetime | No | Yes |
| Step-up for sensitive actions | No | Yes |

## Experimental methodology

The submission dataset was generated on **1 November 2026**. Every `(scenario, profile)` condition was executed three times, producing 18 new runs in total.

For every run the lab records:

- whether an authenticated session was obtained;
- whether the protected endpoint returned the victim identity;
- time to compromise when successful;
- number of attacker requests;
- number of victim interactions; and
- whether an alert was generated.

The raw submission evidence is available in:

- [`Visual baseline → hardened comparison`](artifacts/RESULTS_COMPARISON.md)
- [`submission-results.csv`](artifacts/results/submission-results.csv)
- [`submission-results.json`](artifacts/results/submission-results.json)

One-time handoff URLs and ephemeral TOTP values are redacted from the JSON artifact.

## Preliminary results

| Scenario | Profile | Successful bypasses | Protected endpoint | Median compromise time | Requests per run | Alerts | Main observation |
|---|---|---:|---:|---:|---:|---:|---|
| 4-digit TOTP brute force | Baseline | 3/3 | 3/3 | 1,195 ms | 357 | 0/3 | Online enumeration found the current code and created an attacker session. |
| 4-digit TOTP brute force | Hardened | 0/3 | 0/3 | — | 8 | 3/3 | The five-guess limit stopped enumeration before a valid code was found. |
| Real-time TOTP phishing | Baseline | 3/3 | 3/3 | 821 ms | 4 | 0/3 | A current TOTP was captured, relayed, and exchanged for a valid session. |
| Real-time TOTP phishing | Hardened | 3/3 | 3/3 | 798 ms | 4 | 0/3 | Conventional TOTP remained phishable; rate limiting did not stop a correct first relay. |
| MFA fatigue | Baseline | 3/3 | 3/3 | 1,851 ms | 22 | 0/3 | Ten prompts were delivered and one blind `Aprovo` was enough to compromise the account. |
| MFA fatigue | Hardened | 0/3 | 0/3 | — | 20 | 3/3 | Three prompts were delivered, seven were rate-limited, one remained active with number matching, and the victim rejected it. |

### Interpretation

- **Brute force:** attempt limiting was effective against the deliberately weak four-digit code space.
- **MFA fatigue:** a single mistaken approval compromised every baseline run. Number matching, one active challenge, rate limiting, and alerting changed the decision context and blocked all three hardened runs when the unsolicited request was rejected.
- **TOTP phishing:** the hardened settings did **not** prevent a correct TOTP from being relayed in real time. This is an important result rather than a failed test: conventional TOTP is not phishing-resistant.
- **Session handoff:** baseline allowed the newly issued attacker session to be opened in Chrome. Hardened still allowed the original attacker client to reach the protected endpoint, but rejected moving that session into Chrome because the IP/User-Agent context hash changed. Therefore, context binding limited session portability; it did not eliminate the TOTP phishing bypass.

Context binding in this prototype uses IP address and `User-Agent`. These values can be shared or imitated, so it is a risk-reduction control, not proof against all token replay.

## UI evidence

### TOTP brute force: baseline versus hardened

![Brute-force baseline and hardened comparison](artifacts/screenshots/01-bruteforce-baseline-vs-hardened.png)

### Real-time TOTP phishing

Baseline relay report:

![Baseline phishing relay report](artifacts/screenshots/02-phishing-baseline-report.png)

The baseline handoff opens the compromised victim account:

![Baseline compromised account](artifacts/screenshots/03-phishing-baseline-compromised-account.png)

Hardened relay report — the relay itself still succeeds:

![Hardened phishing relay report](artifacts/screenshots/04-phishing-hardened-report.png)

Opening the issued session in a different Chrome context returns to login because context binding rejects it:

![Hardened session context rejected](artifacts/screenshots/05-phishing-hardened-context-blocked.png)

### MFA fatigue

Baseline delivers ten simultaneous prompts. Approving only one is sufficient for compromise:

![Baseline MFA fatigue prompts](artifacts/screenshots/06-fatigue-baseline-multiple-prompts.png)

![Baseline MFA fatigue result](artifacts/screenshots/07-fatigue-baseline-one-accept-result.png)

Hardened leaves one active notification and requires number matching; the unsolicited request is rejected and an alert is recorded:

![Hardened MFA fatigue number matching](artifacts/screenshots/08-fatigue-hardened-number-matching.png)

![Hardened MFA fatigue blocked result](artifacts/screenshots/09-fatigue-hardened-blocked-result.png)

## Reproduce the lab

### Prerequisites

- Python 3.12+
- Node.js **22.12+ or 24**; Node 24 is recommended
- npm
- a Chromium-based browser or Firefox
- optional: [`task`](https://taskfile.dev)

Node 18 is not supported by the installed Vite/Vitest/Rolldown versions. Errors such as `node:util does not provide an export named styleText` indicate that the active Node version is too old.

### Install and run

```bash
./bootstrap.sh
.venv/bin/python scripts/run.py
```

Open:

- Target app: <http://rp.localhost:8000>
- Security lab: <http://lab.localhost:8001>

Generate the victim's current synthetic four-digit TOTP:

```bash
.venv/bin/python scripts/totp.py
```

Validate the complete project:

```bash
task build
```

## Suggested Phase I demonstration

1. Run brute force with **Compare both** and explain why the baseline succeeds while hardened stops after five guesses.
2. Run baseline phishing, enter the current synthetic TOTP on the fake page, and open the compromised account.
3. Repeat phishing with hardened, distinguish the successful relay from the rejected cross-context browser handoff, and avoid claiming that TOTP became phishing-resistant.
4. Keep the synthetic victim dashboard open, start baseline MFA fatigue, and approve one of the ten unsolicited prompts once.
5. Repeat with hardened and show rate limiting, one active prompt, number matching, rejection, and alert generation.
6. Export the measurements and relate each result to RQ1–RQ3.

## Limitations and Phase II work

This is a Phase I pilot, not the complete mechanism-by-attack matrix proposed for the end of the semester. Current limitations include:

- four-digit TOTP is intentionally weak for a short classroom demonstration;
- the phishing simulation captures and relays a TOTP but does not steal an existing victim browser cookie;
- no independent session-token leakage/replay experiment is implemented yet;
- context binding is based only on IP and `User-Agent`;
- the hardened fatigue result includes a correct victim decision to reject an unsolicited number-matching request;
- WebAuthn/FIDO2, OOB OTP attack comparison, fallback/recovery testing, and usability-cost measurement remain future work;
- the services run as local processes rather than isolated containers.

Phase II should add the missing mechanisms and scenarios, repeat the complete evaluation matrix, aggregate results statistically, and compare security benefit against legitimate-user overhead.

## Ethical scope

The attack paths are restricted to loopback services and synthetic `.invalid` accounts. Secrets, OTP values, and session tokens are redacted from stored evidence. The project must not be pointed at real users, external identity providers, or third-party services.

# Phase I Results: Baseline → Hardened

This document presents the same controlled attack under the two security conditions. The arrow means **comparison of conditions**, not that the screenshots are sequential requests from the same run.

## Summary of 18 controlled runs

| Scenario | Baseline weak | → | Hardened | Security conclusion |
|---|---:|:---:|---:|---|
| Four-digit TOTP brute force | 3/3 bypasses | → | 0/3 bypasses | Five-guess rate limiting stopped online enumeration. |
| Real-time TOTP phishing | 3/3 bypasses | → | 3/3 bypasses | A correct TOTP remained relayable; conventional TOTP is not phishing-resistant. |
| MFA fatigue | 3/3 bypasses | → | 0/3 bypasses | One blind approval compromised baseline; number matching, one active prompt, rate limiting, and rejection blocked hardened runs. |

## 1. Four-digit TOTP brute force

The UI displays the paired conditions in one comparison panel:

![Brute-force comparison](screenshots/01-bruteforce-baseline-vs-hardened.png)

| Baseline weak | → | Hardened |
|---|:---:|---|
| Unlimited guesses; the current code was found in all 3 runs. | → | Verification stopped after five failed guesses in all 3 runs. |
| Protected endpoint reached: **3/3** | → | Protected endpoint reached: **0/3** |
| Alerts: **0/3** | → | Alerts: **3/3** |

**Interpretation:** rate limiting directly mitigated the implemented online enumeration attack. The four-digit code is intentionally weak so the experiment can finish during a classroom demonstration.

## 2. Real-time TOTP phishing and relay

### Attack reports

| Baseline weak | → | Hardened |
|---|:---:|---|
| <img src="screenshots/02-phishing-baseline-report.png" alt="Baseline phishing report" width="500"> | **TOTP relay** → | <img src="screenshots/04-phishing-hardened-report.png" alt="Hardened phishing report" width="500"> |
| Correct TOTP relayed; protected endpoint reached **3/3**. | → | Correct TOTP relayed; protected endpoint still reached **3/3**. |

### Browser handoff after the relay

| Baseline weak | → | Hardened |
|---|:---:|---|
| <img src="screenshots/03-phishing-baseline-compromised-account.png" alt="Baseline compromised account" width="500"> | **Session handoff** → | <img src="screenshots/05-phishing-hardened-context-blocked.png" alt="Hardened session context rejected" width="500"> |
| The issued attacker session could be moved into Chrome and opened as the victim. | → | Chrome returned to login because its context differed from the client that received the session. |

**Interpretation:** hardened did not stop the phishing relay. It only prevented the later cross-context browser handoff through IP/User-Agent context binding. The original attacker client had already reached the protected endpoint, so the hardened phishing outcome correctly remains `BYPASS_SUCCESS`.

## 3. MFA fatigue / push bombing

### Prompt presented to the synthetic victim

| Baseline weak | → | Hardened |
|---|:---:|---|
| <img src="screenshots/06-fatigue-baseline-multiple-prompts.png" alt="Ten baseline push prompts" width="390"> | **Prompt controls** → | <img src="screenshots/08-fatigue-hardened-number-matching.png" alt="Hardened number matching prompt" width="390"> |
| Ten active prompts were delivered. A blind `Aprovo` button was available on every prompt. | → | Three requests were delivered, seven were rate-limited, older prompts were cancelled, and one number-matching request remained active. |

### Measured outcome

| Baseline weak | → | Hardened |
|---|:---:|---|
| <img src="screenshots/07-fatigue-baseline-one-accept-result.png" alt="Baseline fatigue bypass result" width="500"> | **One victim decision** → | <img src="screenshots/09-fatigue-hardened-blocked-result.png" alt="Hardened fatigue blocked result" width="500"> |
| One approval compromised the account in **3/3** runs. | → | The unsolicited number-matching request was rejected; the attack was blocked with an alert in **3/3** runs. |

**Interpretation:** baseline demonstrates the core MFA-fatigue risk: the victim needs to make only one mistaken approval. Hardened changes the prompt and limits flooding, but it still depends on the user refusing an unsolicited request. Number matching reduces blind approval; it does not make every user decision automatically safe.

## Research-question mapping

- **RQ1 — Which bypasses succeed?** Brute force and fatigue succeeded only against baseline; real-time TOTP phishing succeeded against both profiles.
- **RQ2 — What effort was required?** The artifacts record requests, time, and victim interactions for every run. Baseline fatigue required exactly one victim approval.
- **RQ3 — Which mitigations helped?** Attempt limits stopped enumeration; rate limiting, one active prompt, number matching, rejection, and alerting stopped the tested fatigue runs; context binding limited session portability but did not stop TOTP relay.

Raw measurements: [`results/submission-results.csv`](results/submission-results.csv) and [`results/submission-results.json`](results/submission-results.json).

# Phase I evidence

This directory contains the controlled submission evidence generated on 1 November 2026.

Start with [`RESULTS_COMPARISON.md`](RESULTS_COMPARISON.md) for the visual baseline → hardened comparison used in the Phase I defense.

## Results

- `results/submission-results.csv` — compact table for analysis or spreadsheet import.
- `results/submission-results.json` — complete structured results and per-run details.

The dataset contains 18 runs: three repetitions of each scenario under the baseline and hardened profiles. One-time session-handoff URLs and ephemeral TOTP values are redacted from the JSON artifact.

## Screenshots

1. `01-bruteforce-baseline-vs-hardened.png`
2. `02-phishing-baseline-report.png`
3. `03-phishing-baseline-compromised-account.png`
4. `04-phishing-hardened-report.png`
5. `05-phishing-hardened-context-blocked.png`
6. `06-fatigue-baseline-multiple-prompts.png`
7. `07-fatigue-baseline-one-accept-result.png`
8. `08-fatigue-hardened-number-matching.png`
9. `09-fatigue-hardened-blocked-result.png`

The screenshots were captured from the real local React UI while the FastAPI services executed the experiments. They are not mockups.

## Interpretation boundary

- A bypass requires successful access to the protected endpoint as the synthetic victim.
- Hardened TOTP phishing still reaches the protected endpoint; only the later cross-context browser handoff is rejected.
- Baseline MFA fatigue succeeds after one approval among ten prompts.
- Hardened MFA fatigue is blocked in this dataset after rate limiting, number matching, and an explicit victim rejection.
- These are Phase I pilot results, not the final full proposal matrix.

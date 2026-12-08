# Verification log: 01 Alert Triage Queue

Date: 2026-09-19
Environment: Linux sandbox (kernel 6.18), Python 3.11.15, fresh virtual environment, no third-party packages. Clean copy of the project folder. System time zone was PDT.
ATT&CK IDs checked against the official MITRE STIX data, enterprise-attack v19.2.

## Commands executed

| # | Command | Result |
|---|---|---|
| 1 | `python3 -m venv .venv` and activate | Pass |
| 2 | `python --version` | Pass, 3.11.15 |
| 3 | `python triage.py --help` | Pass |
| 4 | `python triage.py --answers data/sample_answers.json --analyst sample` | Pass, `recorded 6/40 decisions` |
| 5 | `python score_shift.py results/shift_sample_<ts>.json` | Pass, verdict accuracy 16.7 (sample is deliberately wrong) |
| 6 | `python triage.py --analyst demo --limit 1` with typed input | Pass, prompts, validation and save work |
| 7 | Interactive run with invalid verdict and invalid technique | Pass, tool re-prompts |
| 8 | Interactive run ended early, then `--resume <file>` | Pass, continues with remaining alerts |
| 9 | Full 40-alert shift entered by the verifier through `--answers` (own decisions made by reading the alerts, before comparing with the key) | Pass, 40/40 recorded |
| 10 | `python score_shift.py <verifier shift> --show-rationale` | Pass: verdict 92.5, malicious vs benign 100, technique exact 97.5, missed escalations 0 |
| 11 | `python score_shift.py <shift>` with `answer_key/` moved away (simulates public clone) | Pass, clear message, exit 1 |
| 12 | `python answer_key/_build_dataset.py` twice | Pass, byte-identical output |
| 13 | `git init; git add .; git status` in a copy | Pass, `answer_key/` and `results/` not staged |

Console output is in `expected_outputs/`.

## "Your task" steps tried by the verifier

- Full triage of all 40 alerts: achievable from the evidence given. Three BTP versus FP disagreements with the key (ALR-0004, ALR-0029, ALR-0037). Documented in the guide as a judgement call.
- Attack chains: at least three exist (BW-LT-033 phishing chain; BW-LT-112 to BW-SRV-DB02 credential theft and lateral movement; BW-LT-066 tool download, scan and Kerberoasting; plus BW-LT-019 stealer persistence).
- Scoring accepts a completed shift file and writes the markdown report.

## Defects found and fixed

| # | Defect | Fix |
|---|---|---|
| 1 | 35 of 40 alerts had a `created` time earlier than the events in their own log snippets | Builder now sets `created` to the latest leading log time plus 2 minutes. `data/alerts.json` rebuilt |
| 2 | Key used T1070.001 and T1562.001, both revoked in ATT&CK v19 (April 2026) | Key now uses T1685.005 and T1685 and accepts the old IDs |
| 3 | Rationale said "T1569.002 also acceptable" but the scorer marked it wrong; same rule had different key techniques for two alerts | Builder writes an `also_accept` list from the rationale text; scorer counts those as correct |
| 4 | `.gitignore` did not exclude `answer_key/` | Added, plus `.venv/` and OS files |
| 5 | Scoring from a clone without the key crashed with a Python traceback | Friendly message and exit code 1 |
| 6 | Files read and written with the platform default encoding (cp1252 on Windows) | All file I/O now uses UTF-8 |
| 7 | Guide used `python` only | Guide explains `python3` on Ubuntu and gives PowerShell activation and execution-policy fix |
| 8 | Scenario said "day shift" while alerts span 07:04 to 15:02 | Guide now says you take over a queue that built up during the day |

## Not executed here

| Item | Reason | What to watch for |
|---|---|---|
| Windows PowerShell and cmd runs | No Windows in the sandbox | Activation command and execution policy (see troubleshooting). Code uses `pathlib` and UTF-8, so paths and encoding should behave the same |
| A human-timed interactive shift of 40 alerts | Verifier used replay mode with made-up times | Your time metrics will be real; the verifier's 162 s mean is not a benchmark |
| `git push` to GitHub | No credentials | First push asks for browser sign-in or a personal access token |

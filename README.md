# SOC Alert Triage Simulator

A command-line simulator of a Tier 1 Security Operations Center (SOC) shift. It presents a queue of 40 synthetic security alerts with log evidence, times each decision, and scores the analyst on verdict accuracy, severity, MITRE ATT&CK mapping, escalation decisions and speed.

I used it to practise the core of the Tier 1 job: reading an alert, deciding true positive, benign true positive or false positive, and deciding what must go to Tier 2.

## Why it matters for a SOC analyst role

Most home labs show that you can build a detection. The first year of a SOC job is mostly the opposite side: working the output of detections, quickly, without missing the one alert that matters. This project measures exactly that, including the worst error an analyst can make, a missed escalation.

## Workflow

```mermaid
flowchart LR
    A[data/alerts.json<br/>40 synthetic alerts] --> B[triage.py<br/>sort by severity, then age]
    B --> C[Analyst decision per alert<br/>verdict, severity, ATT&CK ID,<br/>escalate y/n, evidence note]
    C --> D[results/shift_NAME_TIME.json<br/>saved after every alert]
    D --> E[score_shift.py]
    K[answer_key/ - local only,<br/>not in this repo] --> E
    E --> F[Console metrics +<br/>shift_*.score.md report]
    F --> G[Shift journal, attack chains,<br/>escalation tickets in docs/]
```

## Features

- 40 alerts from 7 sources: identity provider, EDR/Sysmon, mail gateway, proxy, WAF, VPN, domain controller
- Three multi-alert attack chains hidden in the queue, plus authorised IT work and rule-logic false positives
- Timer per alert, autosave after every decision, resume after interruption
- Replay mode: decisions can be loaded from a JSON file (used for testing)
- Scoring: verdict accuracy, malicious-versus-benign accuracy, severity (exact and within one level), ATT&CK technique (exact, accepted alternative, or same parent), missed and unnecessary escalations, mean and median time to triage
- Markdown score report per shift
- Technique IDs follow MITRE ATT&CK v19 (April 2026). Older IDs that many tools still show are accepted as alternatives

## Tech stack

Python 3.10+ standard library only (argparse, json, statistics, datetime). No packages to install.

## Repository structure

```
soc-alert-triage-simulator/
  README.md
  triage.py                 # shift simulator
  score_shift.py            # scorer (needs the local answer key)
  data/alerts.json          # the 40 alerts
  data/sample_answers.json  # format example for replay mode (answers are deliberately wrong)
  templates/                # shift journal and escalation ticket templates
  expected_outputs/         # console output from a verified run, for comparison
  docs/                     # my checklist, journals, tickets, screenshots
  docs_src/                 # step-by-step guide, interview prep, resume text
  VERIFICATION_LOG.md
```

The `answer_key/` folder is intentionally not published (see `.gitignore`), so the exercise stays useful for other people. Without it `score_shift.py` stops with a clear message.

## Quick start

Windows (PowerShell or cmd):

```
python --version
python triage.py --analyst yourname --limit 5
```

Ubuntu / macOS:

```bash
python3 --version
python3 triage.py --analyst yourname --limit 5
```

Full shift and scoring (scoring needs the private `answer_key/` folder):

```
python triage.py --analyst yourname
python score_shift.py results/shift_yourname_<timestamp>.json --show-rationale
```

## Sample output

Produced from the bundled synthetic data during verification on 2026-09-19. One alert as the analyst sees it:

```
==============================================================================
[1/1] ALR-0038  Endpoint protection tampering
tool severity: critical   created: 2026-03-10T08:16:00
host: BW-LT-033   user: jnguyen
summary: Real-time protection disabled via PowerShell.
-- log snippets --
  08:14 BW-LT-033 Defender EventID 5001 real-time protection disabled
  08:14 Sysmon EID 1 parent=powershell.exe (same process tree as 08:12 encoded command)
-- context --
  Same host as the encoded PowerShell and DNS beaconing alerts.
==============================================================================
verdict [TP/BTP/FP]:
```

Score output format (this example is the bundled format-only sample file, which is deliberately wrong, so the numbers mean nothing):

```
analyst                              sample
scored                               6
queue_size                           40
untriaged                            34
verdict_accuracy_pct                 16.7
malicious_vs_benign_accuracy_pct     50.0
...
missed_escalations                   0
unnecessary_escalations              0
mean_time_to_triage_s                195.0
```

## What came with the lab and what I did

This repository is a guided home lab. The starter code, the synthetic data and the templates came with the lab. I did not write them from scratch.

My own work in this repository:

- Wrote my own triage checklist before the first full shift (`docs/triage_checklist.md`).
- Triaged the 40-alert queue in two timed shifts, five days apart, and scored both.
- Reviewed every alert I got wrong and kept a journal for each shift (`docs/shift1_journal.md`, `docs/shift2_journal.md`), including 9 detailed missed-escalation reviews and 4 rule-tuning ideas.
- Reconstructed 4 multi-alert attack chains in time order from the log-snippet timestamps and mapped each step to MITRE ATT&CK v19, looking up all 15 technique IDs myself (`docs/attack_chains.md`).
- Wrote 3 escalation tickets with evidence, scope and next steps (`docs/tickets/`): two multi-alert incidents and one insider-risk case.
- Implemented one extension: `score_shift.py` now appends one line per scored shift to `results/history.csv` (kept local, like the rest of `results/`), so improvement can be tracked across shifts.
- I used an AI assistant as a coach to explain log lines and review my write-ups. The triage decisions in both shifts are my own.

## My results

All numbers below were printed by `score_shift.py`.

| Metric | Shift 1 (2026-12-02) | Shift 2 (2026-12-07) |
|---|---|---|
| Alerts triaged | 40 / 40 | 40 / 40 |
| Verdict accuracy | 32.5% | 75.0% |
| Malicious vs benign accuracy | 45.0% | 92.5% |
| Severity within one level | 47.5% | 97.5% |
| ATT&CK technique exact match | 0% | 30% |
| Missed escalations | 9 | 0 |
| Unnecessary escalations | 11 | 1 |
| Mean time to triage | 59.2 s | 62.3 s |

**How to read this honestly:** between the two shifts I reviewed the answer key for all 40 alerts and wrote the journal, attack chains and tickets, and my speed per alert did not change. Part of the improvement is recall from that review, not only better real-time triage. Technique mapping (30%) and evidence notes (left empty in shift 2) are still weak; both are covered in `docs/shift2_journal.md`.

Attack chains I reconstructed: 4 chains covering 11 alerts. See `docs/attack_chains.md`.

Screenshots:

- `docs/screenshots/01-alert-display.png` : one alert in the terminal with my decision
- `docs/screenshots/02-shift1-score.png` : shift 1 score output
- `docs/screenshots/03-shift2-score.png` : shift 2 score output
- `docs/screenshots/04-escalation-ticket.png` : one finished escalation ticket

## Skills demonstrated

Alert triage; true positive / benign true positive / false positive classification; severity assessment using asset and user context; MITRE ATT&CK mapping; escalation criteria; correlating alerts into incidents; ticket writing; Windows Security event IDs (4624, 4625, 4648, 4698, 4720, 4732, 4740, 4769, 7045, 1102); Sysmon event IDs (1, 3, 10, 13); identity and email alerts (impossible travel, MFA fatigue, inbox rules, OAuth consent); SOC metrics (mean time to triage, missed escalation rate); Python.

## Frameworks mapped

- MITRE ATT&CK Enterprise v19: 28 techniques across the queue, for example T1078.004 Cloud Accounts, T1110.003 Password Spraying, T1621 MFA Request Generation, T1059.001 PowerShell, T1003.001 LSASS Memory, T1558.003 Kerberoasting, T1021.002 SMB/Windows Admin Shares, T1685 Disable or Modify Tools, T1567.002 Exfiltration to Cloud Storage
- NIST SP 800-61 incident response life cycle: this project practises the detection and analysis phase and the hand-off to containment

## Lessons learned

- **Most common mistake:** closing real attacks as BTP or FP without proof of authorisation. In shift 1, 10 real attacks were closed that way, and I also treated blocked or quarantined attacks as benign. Blocked or quarantined attacks are still TP: blocking lowers the severity and removes the need to escalate, but it does not change the verdict.
- **What my checklist changed:** in shift 2 every real attack was escalated (0 missed escalations, down from 9). The rules that made the difference: no ticket or change record means it can't be BTP; check what happened just before and just after an alert; raise severity when the alert is part of a chain on the same host or user.
- **Disagreeing with the key:** after review I agree with the key's verdicts. The closest call was ALR-0026 (LSASS access by our own vendor-signed EDR sensor across 119 hosts after an update): BTP or FP. I agree it is FP, because the rule should exclude the sensor by signer and path. I still got it wrong in shift 2, in under 20 seconds, which taught me to slow down on alerts that look familiar.
- **Where tool severity was wrong:** ALR-0033 (USB executable) came in as low, but the host is the server that signs the company's release binaries and policy blocks removable media on servers, so in shift 2 I rated it a true positive and escalated it (in shift 1 I had closed it as BTP/low). In the other direction, I learned to use the full scale instead of rating every attack critical and every benign alert low.

## Future improvements

- Asset-criticality sorting so servers and privileged users come first
- Chart the shift history CSV (implemented above) over more shifts
- An SLA flag for critical alerts not triaged within 15 minutes
- Ten more alerts based on cloud (AWS/Azure) detections

## Disclaimer

Lab and learning project. All data is synthetic: documentation IP ranges (RFC 5737), `.test` and `example.com` domains, invented people and an invented company. Log snippets are simplified summaries, not raw vendor events. Nothing here came from a real organisation.

## Author

Janaki Meenakshi Sundaram
GitHub: https://github.com/janu2602
LinkedIn: https://linkedin.com/in/janaki-meenakshi-sundaram

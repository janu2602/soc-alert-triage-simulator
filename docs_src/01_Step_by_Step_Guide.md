# Project 1: SOC Alert Triage Simulator. Step-by-Step Guide

Verified on 2026-09-19 with Python 3.11 on Linux. Every command below was run exactly as written. Windows forms of the commands are given where they differ.

## What you will do

You play the Tier 1 analyst at Brightwave Labs, an invented 120-person software company in San Jose. It is Tuesday 10 March 2026. You take over a queue of 40 alerts that built up during the day. Alerts come from the identity provider (IdP), EDR (Endpoint Detection and Response) with Sysmon, the mail gateway, the web proxy, the WAF (Web Application Firewall), the VPN and the domain controller.

For each alert you decide five things: verdict, severity, MITRE ATT&CK technique, escalate or not, and a one-line evidence note. The tool times you. Afterwards a second script scores you.

Some alerts belong to the same attack. Some look alarming but are authorised IT work. Some are rule logic problems. The severity given by the tool is not always right.

## Verdict definitions used in this project

| Verdict | Meaning | Example |
|---|---|---|
| TP (true positive) | The activity is malicious or breaks policy | Encoded PowerShell started by Word that calls an unknown host |
| BTP (benign true positive) | The rule fired correctly, but the activity is authorised | PsExec used by IT inside an approved change window |
| FP (false positive) | The rule logic is wrong for this event | "Impossible travel" where the second IP is the company's own VPN exit |

A TP does not always need escalation. A blocked scan or a quarantined installer is real but low severity, and you close it with a note. SOCs differ on these labels, so always say which definition you use.

The line between BTP and FP is a judgement call. In my verification run I disagreed with the key on three alerts in exactly this way (BTP versus FP). The score called "malicious vs benign accuracy" ignores that difference, so look at both numbers.

## Time plan

| Phase | Time |
|---|---|
| 0. Set up | 15 min |
| 1. Warm-up with 5 alerts, write your checklist | 30 min |
| 2. Shift 1: full queue of 40 | 2 to 2.5 h |
| 3. Score, review every miss, shift journal | 1 h |
| 4. Three escalation tickets | 1 h |
| 5. Shift 2 (at least three days later) and comparison | 1.5 h |
| 6. Publish to GitHub | 45 min |
| Total | 7 to 8 h |

## Phase 0: set up (15 min)

### Prerequisites

- Python 3.10 or newer. Nothing else to install.
- Windows: install Python from python.org or the Microsoft Store. Tick "Add python.exe to PATH" in the installer.
- Ubuntu VM: `sudo apt update && sudo apt install -y python3 python3-venv git`
- Git: Windows from git-scm.com; Ubuntu from the command above.
- A browser tab open at https://attack.mitre.org

### Step 0.1: open a terminal in the project folder

The paths below assume that you extracted `Janaki_SOC_Analyst_Projects.zip` into your Documents folder on Windows, or into your home folder on Ubuntu. Change the first part of the path if you put it somewhere else.

Windows PowerShell:

```
cd $HOME\Documents\SOC_Analyst\01-alert-triage-queue
python --version
```

Ubuntu:

```bash
cd ~/SOC_Analyst/01-alert-triage-queue
python3 --version
```

Expected result: `Python 3.10` or higher (the verified run used `Python 3.11.15`).

Important: on Ubuntu the command is `python3`. On Windows it is `python`. The rest of this guide writes `python`. On Ubuntu type `python3` instead, or use the virtual environment in step 0.2, inside which `python` works on both systems.

### Step 0.2 (optional): virtual environment

This project needs no packages, so a virtual environment is optional. If you want the same habit for every project:

Windows PowerShell:

```
python -m venv .venv
.venv\Scripts\Activate.ps1
```

If PowerShell says running scripts is disabled, run this once and try again: `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`. In cmd.exe use `.venv\Scripts\activate.bat` instead.

Ubuntu:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### Step 0.3: check the tool starts

```
python triage.py --help
```

Expected result: a usage text that begins with `usage: triage.py [-h] [--alerts ALERTS] [--analyst ANALYST] [--limit LIMIT]`.

Checkpoint: help text is shown and there is no error.

Rule for yourself: do NOT open the `answer_key/` folder until you have finished and scored shift 1. It contains the key and the script that builds the data.

## Phase 1: warm-up (30 min)

### Step 1.1: triage five alerts

```
python triage.py --analyst janaki --limit 5
```

Expected result: the line `5 alerts in queue. Ctrl+C saves progress and exits.` and then the first alert. The queue is sorted by tool severity (critical first), then oldest first, so the first alert you see is:

```
[1/5] ALR-0038  Endpoint protection tampering
tool severity: critical   created: 2026-03-10T08:16:00
host: BW-LT-033   user: jnguyen
```

For each alert answer the five prompts:

1. `verdict [TP/BTP/FP]:` type `TP`, `BTP` or `FP` (upper or lower case)
2. `your severity [...]:` type `critical`, `high`, `medium`, `low` or `informational`
3. `ATT&CK technique ...:` type an ID such as `T1110` or `T1110.003`
4. `escalate to Tier 2 / IR? [y/n]:` type `y` or `n`
5. `notes ...:` one line naming the evidence that decided it. Press Enter to leave it empty, but do not make that a habit.

If you type something invalid, the tool prints `invalid. expected: ...` and asks again.

At the end you should see `recorded 5/5 decisions -> results/shift_janaki_<timestamp>.json` and the next command to run.

### Step 1.2: score the warm-up

Copy the file name from the last line of the previous output:

```
python score_shift.py results/shift_janaki_<timestamp>.json
```

On Windows you can type `results\` and press Tab to complete the file name. Forward slashes also work on Windows.

Expected result: a list of metrics such as `verdict_accuracy_pct` and `missed_escalations`, then `report -> results/shift_janaki_<timestamp>.score.md`. With only 5 of 40 alerts done, `untriaged` shows 35. That is correct.

Checkpoint: a `.score.md` file exists in `results/`.

### Step 1.3: Your task, write a triage checklist

Before the full shift, write your own one-page checklist and save it as `docs/triage_checklist.md`. Suggested questions:

1. Who is the user and what is their job?
2. Is the host managed? Is it a server, and how critical is it?
3. Is there a ticket or change record that explains the activity?
4. Is the source internal, corporate VPN, or external?
5. Has this exact behaviour been seen before on this host?
6. Are there other alerts today for the same host or user?
7. What would I need to see to call this benign, and do I see it?

## Phase 2: shift 1 (2 to 2.5 h)

### Step 2.1: run the full shift

```
python triage.py --analyst janaki
```

Expected result: `40 alerts in queue.` The warm-up was saved in a different file, so this is a fresh shift of all 40.

Rules for yourself:

1. Do not stop the clock to research for 20 minutes. If you must look up an event ID or technique, do it, but the time counts. That is how the job works.
2. Notes such as "looks bad" are not acceptable in a real SOC. Name the log line.
3. Before deciding, scroll your memory: have I seen this host or user already today?

Your task: for each alert decide verdict, severity, the ATT&CK technique the rule is looking for, escalate or not, and the evidence note.

### Step 2.2: if you are interrupted

Press Ctrl+C. Progress is saved after every alert. Continue later with:

```
python triage.py --resume results/shift_janaki_<timestamp>.json --analyst janaki
```

Expected result: the queue count shows only the remaining alerts.

Checkpoint: the last line says `recorded 40/40 decisions`.

## Phase 3: score and review (1 h)

### Step 3.1: score with rationale

```
python score_shift.py results/shift_janaki_<timestamp>.json --show-rationale
```

Expected result: the metrics list, and a report file next to the shift file. Open the `.score.md` file in a text editor or on GitHub preview. It has three parts: missed escalations (fix these first), unnecessary escalations, and a per-alert table where an `X` marks each field that differs from the key.

How the score works:

| Metric | Meaning |
|---|---|
| verdict_accuracy_pct | Exact match on TP / BTP / FP |
| malicious_vs_benign_accuracy_pct | TP versus not TP. Confusing BTP with FP is a smaller error |
| severity_exact_pct, severity_within_one_pct | Exact, and within one level |
| technique_exact_pct | Your ID equals the key ID or one listed as also acceptable |
| technique_parent_pct | Same parent technique, for example T1110 for T1110.003 |
| missed_escalations | Key says escalate, you did not. The worst error |
| unnecessary_escalations | You escalated, key says no. Costs Tier 2 time |
| mean_time_to_triage_s | Average seconds per alert |

For reference, the verifier's run (entered from a prepared file, not a real timed shift) scored 92.5% verdict accuracy, 100% malicious versus benign, 0 missed escalations. Do not copy these numbers. Yours will differ and that is the point.

A note on technique IDs: MITRE ATT&CK v19 (April 2026) split the old Defense Evasion tactic and replaced some IDs. "Clear Windows Event Logs" moved from T1070.001 to T1685.005, and "Disable or Modify Tools" moved from T1562.001 to T1685. Many SIEM and EDR tools still show the old IDs. The key uses the new IDs and accepts the old ones.

### Step 3.2: Your task, the shift journal

Copy `templates/shift_journal.md` to `docs/shift1_journal.md` and fill it in.

1. For each miss, find the exact log line you overlooked.
2. Group the alerts that belong to the same incident. There are at least three multi-alert attack chains. Hint: group by host and by user, then order by time.
3. Write each chain in ATT&CK order and save it as `docs/attack_chains.md`.
4. If you disagree with the key, write your argument with the evidence line. The key is one analyst's view. Defending a call is an interview skill.

Checkpoint: journal complete, chains written.

## Phase 4: escalation tickets (1 h)

Your task: pick three alerts or alert groups you escalated. Write a ticket for each with `templates/escalation_ticket.md` and save them as `docs/tickets/INC-001.md` and so on. One of them must be a multi-alert incident. Test: a Tier 2 analyst must be able to act on your ticket without reopening the raw alerts.

## Phase 5: shift 2 (1.5 h)

Wait at least three days so you are not reciting from memory.

```
python triage.py --analyst janaki2
python score_shift.py results/shift_janaki2_<timestamp>.json --show-rationale
```

Your task: build a table of shift 1 versus shift 2 (verdict accuracy, missed escalations, mean time to triage). These are the numbers for your resume bullets. Be honest: you have now seen the answers once, so say that when you present the improvement.

## Optional: replay mode

You can write decisions in a JSON file and replay them without prompts. `data/sample_answers.json` shows the format only. Its answers are deliberately wrong.

```
python triage.py --answers data/sample_answers.json --analyst sample
```

Expected result: `recorded 6/40 decisions`, and scoring that file gives `verdict_accuracy_pct 16.7`. Add `"triage_seconds": 120` per alert if you want time metrics in replay mode.

## Extension points

Search the code for `# TODO (Janaki):`.

1. `triage.py`: add asset criticality to the sort (servers and privileged accounts first).
2. `score_shift.py`: append one line per shift to `results/history.csv` so you can chart improvement.

Implement at least one and describe it in your README.

## Evidence and screenshots to capture

| File | What it shows |
|---|---|
| `docs/screenshots/01-alert-display.png` | One alert in the terminal with your decision typed in |
| `docs/screenshots/02-shift1-score.png` | Shift 1 metrics in the terminal |
| `docs/screenshots/03-shift2-score.png` | Shift 2 metrics |
| `docs/screenshots/04-escalation-ticket.png` | One finished ticket rendered on GitHub |
| `docs/triage_checklist.md`, `docs/shift1_journal.md`, `docs/shift2_journal.md` | Your written work |
| `docs/attack_chains.md`, `docs/tickets/INC-00x.md` | Chains and tickets |

Do not publish screenshots of the rationale section or the per-alert key columns. They spoil the exercise for others.

## Phase 6: publish to GitHub (45 min)

### What must NOT be published

- `answer_key/` (the key and the builder script). The `.gitignore` in this folder already excludes it.
- `results/` raw shift files and `.score.md` reports that contain the key columns. Also excluded.
- In your journals, describe your misses without pasting the key's rationale text.

### Steps

1. Create an empty repository on github.com named `soc-alert-triage-simulator`. Do not add a README there.
2. In the project folder:

```
git init
git add .
git status
```

3. Read the `git status` list. Check that `answer_key/` and `results/` are NOT listed. If they are, stop and check that the file `.gitignore` exists in this folder.
4. Commit and push:

```
git commit -m "SOC alert triage simulator: code, data, templates, my shift write-up"
git branch -M main
git remote add origin https://github.com/janu2602/soc-alert-triage-simulator.git
git push -u origin main
```

GitHub asks for a login the first time. Use the browser sign-in window, or a personal access token as the password. Your account password does not work for `git push`.

5. On GitHub, add the repository description and topics from `docs_src/03_Resume_and_LinkedIn.md`.

## Troubleshooting

| Problem | Cause and fix |
|---|---|
| `python: command not found` on Ubuntu | Use `python3`, or activate the virtual environment |
| `python` opens the Microsoft Store on Windows | Python is not installed or not on PATH. Reinstall and tick "Add python.exe to PATH" |
| `Activate.ps1 cannot be loaded because running scripts is disabled` | `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`, then activate again |
| `invalid. expected: format like T1059.001` | Type the technique as `T1110` or `T1110.003`. Letters and digits only |
| `invalid. expected: TP, BTP, FP` | You typed something else, for example `yes`. Type one of the three |
| Closed the terminal in the middle of a shift | `python triage.py --resume results/<file>.json --analyst janaki` |
| `answer key not found: answer_key/answer_key.json` | You are scoring from a fresh clone of the public repo. Score from your local copy, or pass `--key <path>` |
| Mean time is 0 in replay mode | Replay uses `triage_seconds` from the answers file. Add it per alert |
| `FileNotFoundError: ... alerts.json` | Run from the project folder, or pass `--alerts <path>` |
| Want to rebuild the data | `python answer_key/_build_dataset.py`. This file contains spoilers. The output is identical every time |

## Completion checklist

- [ ] Triage checklist written before shift 1
- [ ] Shift 1 completed (40/40) and scored
- [ ] Shift journal with every miss analysed
- [ ] Attack chains reconstructed and mapped to ATT&CK
- [ ] Three escalation tickets, one multi-alert
- [ ] Shift 2 completed, comparison table
- [ ] At least one TODO extension implemented
- [ ] Screenshots captured
- [ ] README "My results" filled with my own numbers
- [ ] `git status` checked: no `answer_key/`, no `results/`
- [ ] Pushed to GitHub, description and topics set

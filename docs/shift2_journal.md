# Shift journal: 2026-12-07, shift 2

Shift 2 was run 5 days after shift 1 (2026-12-02), after a full review of shift 1 (journal, attack chains, escalation tickets).

## Shift 1 vs shift 2

| Metric | Shift 1 (2026-12-02) | Shift 2 (2026-12-07) | Change |
|---|---|---|---|
| Verdict accuracy | 32.5% | 75.0% | +42.5 pts |
| Malicious vs benign accuracy | 45.0% | 92.5% | +47.5 pts |
| Severity exact / within one | 25.0% / 47.5% | 52.5% / 97.5% | +27.5 / +50 pts |
| Technique exact / parent | 0% / 10% | 30% / 45% | +30 / +35 pts |
| Escalation accuracy | 50.0% | 97.5% | +47.5 pts |
| Missed escalations | 9 | 0 | -9 |
| Unnecessary escalations | 11 | 1 | -10 |
| Mean / median time per alert | 59.2 s / 34 s | 62.3 s / 40.7 s | about the same |
| Total time | 39.5 min | 41.5 min | about the same |

## Honest note on the improvement

Between Shift 1 and Shift 2, I reviewed the key across all 40 alerts and wrote the shift journal, attack chains, and escalation tickets, while my per-alert triage speed stayed roughly the same (62.3 s mean vs. 59.2 s; 41.5 min vs. 39.5 min). So part of the improvement is recall from that review, not only better real-time triage.

## What improved

- No missed escalations: every real attack was escalated, including all four attack chains.
- Severity within one level went from 47.5% to 97.5%: no attack was rated low.
- Unnecessary escalations dropped from 11 to 1, cutting noise on routine administrative activity and expected behavior.

## What did not improve, and why

### 1. BTP used as the default for benign alerts (8 of 10 verdict misses)
- Called BTP, key FP: ALR-0002, 0004, 0010, 0020, 0029, 0032, 0037
- Blocked or quarantined attacks called BTP, key TP: ALR-0007, 0015
- **What I will do differently:** Separate authorization/expected behavior from rule accuracy—use FP when expected or authorized activity triggers a poorly scoped or noisy rule, use TP when hostile activity occurs even if blocked or quarantined, and use BTP only when the rule worked correctly and a ticket or approval proves the activity was authorised.

### 2. ALR-0026 repeated the shift 1 mistake
- Called TP / critical / escalate again, in 18.8 seconds, after writing a full review and a tuning row for this exact alert.
- **What I will do differently:** Slow down on familiar alerts and verify host role, signer, and post-update context before entering a verdict instead of reacting quickly to high tool severity.

### 3. Technique IDs mostly not looked up (30% exact)
- Several entries were deprecated or non-existent IDs (T1155, T1156, T1159, T1160, T1254, T1697).
- Several alerts had the correct ID in my attack chains three days earlier but a different ID in this shift (ALR-0038, 0027, 0034, 0035, 0017, 0023, 0008, 0021, 0009).
- **What I will do differently:** Stop guessing IDs from memory; look up verified technique IDs from reference material during triage and keep mappings consistent with attack-chain notes.

### 4. Severity used as two levels only
- Almost every TP rated critical (key: high for ALR-0001, 0009, 0014, 0021, 0028, 0033, 0034, 0039).
- Almost every benign alert rated low (key: informational for most).
- **What I will do differently:** Calibrate severity across the full scale by weighing containment/blocking state, asset criticality, and active exploitation or exfiltration rather than defaulting to critical or low.

## Notes field

- Number of alerts with an empty note: 40 (including ALR-0033).
- **What I will do differently:** Capture at least one concrete indicator or log snippet in the notes field for every alert, even when triaging fast, so every decision is documented for handoff and review.

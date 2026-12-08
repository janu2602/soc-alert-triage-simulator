# Shift journal: 2026-12-02, shift 1

| Metric (from score_shift.py) | Value |
|---|---|
| Alerts triaged / in queue | 40 / 40 |
| Verdict accuracy | 32.5% |
| Malicious vs benign accuracy | 45.0% |
| Missed escalations | 9 |
| Unnecessary escalations | 11 |
| Mean time to triage | 59.2 s (median 34 s, total 39.5 min) |

**Honest notes on this shift:**
- I did not look up ATT&CK techniques in this shift. I entered placeholder IDs, so technique accuracy (0%) reflects that, not a lookup error.
- I triaged too fast (median 34 s) to read the log snippets properly. Target for shift 2: about 2 minutes per alert, checklist every time.
- The 5 warm-up alerts appeared again; I had seen the key for them.

## Alerts I got wrong and why
| Alert | My call | Key | What I missed in the evidence | What I will check next time |
|---|---|---|---|---|
| ALR-0030 | FP / medium / no | TP / critical / yes | EventID 4624 logon_type=10 shows a successful external RDP logon (203.0.113.230) as built-in administrator on BW-SRV-JUMP01 via an unticketed any-source firewall rule, breaking the no-internet-RDP policy. | Check for a ticket/change record and verify policy rules first; if external admin access is exposed without a ticket, mark TP/critical and escalate immediately instead of assuming an FP. |
| ALR-0001 | BTP / high / no | TP / high / yes | The 07:39 login came from Bucharest, RO (203.0.113.77) on an unknown device, with no travel on the HR calendar and no corporate VPN exit in Romania; at 07:41 a new inbox rule ('z') was created to move messages containing 'invoice' to RSS Feeds. That is account compromise / BEC, not authorised activity. | If an impossible-travel alert is followed by mailbox persistence (like a suspicious inbox rule) or comes from an unknown device without HR travel or a corporate VPN exit, then I classify it as TP (high/critical) and escalate immediately. |
| ALR-0008 | BTP / high / no | TP / critical / yes | Trojan:Win32/CredStealer had action=remediation_failed 3 times, masqueraded as svch0st.exe in AppData\Roaming\upd\, made outbound traffic (Sysmon EID 3 to 198.51.100.200:443), set a Sysmon EID 13 Run key ('Updater'), and hit finance manager tbrooks who has banking portal access. | If the AV says remediation_failed—especially with persistence, outbound traffic, or a finance/privileged user—then I treat it as an active compromise (TP/critical) and escalate immediately. |
| ALR-0012 | BTP / low / no | TP / critical / yes | PSEXESVC was installed on BW-SRV-DB02 from sales laptop BW-LT-112 (owner ejones), preceded by EventID 4648 explicit credentials for adm_kowalski, with no change ticket while kowalski was out of office. | If an admin tool is used, I check the source machine, the ticket, and whether the admin is working before calling it BTP; if it comes from a non-IT host with no ticket while the admin is out, I mark TP/critical and escalate. |
| ALR-0016 | BTP / medium / no | TP / critical / yes | WAF ran in alert-only/detection-only mode on /api/v1/reports for production app app.brightwave.example.com with SQLi traffic from 203.0.113.9, returning 26x 200 responses averaging 1.9 MB vs 14 KB normal. | For web attack alerts, I check the WAF action and the response codes and sizes: if a rule is alert-only/detection-only on a production app with 200 responses and abnormally large payloads, I mark TP/critical and escalate immediately. |
| ALR-0017 | FP / low / no | TP / critical / yes | At 10:20 CFO hmartin clicked a phishing link to look-alike domain login-brightwave.test, followed at 10:53 by an unknown-device login from Lagos, NG (203.0.113.201) and a rule forwarding all mail to external freemail h.martin.backup@freemail.test. | For forwarding rules, I check what is forwarded, where to, whose mailbox, and what happened just before: if all mail goes to external freemail after a phishing click or anomalous login—especially for an executive—I mark TP/critical and escalate immediately. |
| ALR-0023 | TP / high / no | TP / critical / yes | On internet-facing web server BW-SRV-WEB01, w3wp.exe spawned cmd.exe (Sysmon EID 1) and IIS APPPOOL\DefaultAppPool created local account support_adm (EventID 4720) and added it to Administrators (EventID 4732). | If a web server process (w3wp.exe) spawns a shell or creates accounts—especially adding them to Administrators on an internet-facing host—then I treat it as active host compromise (TP/critical) and escalate immediately. |
| ALR-0019 | TP / informational / no | TP / critical / yes | 14 MFA pushes came from external IP 203.0.113.88 (13 denied, 1 approved at 11:15), followed at 11:16 by a new MFA device registered for DevOps engineer vsharma who has cloud console access. | For MFA push alerts, I check the source IP and what happened after: if a push was approved—especially after repeated denials from an external IP or followed by a new MFA device on a privileged account—then I treat it as account compromise (TP/critical) and escalate immediately. |
| ALR-0039 | TP / low / no | TP / high / yes | Two minutes after clicking a link in an external email ('You have a new secure document'), HR business partner ywilson consented to unverified 2-day-old app 'Doc Viewer Pro' (1 user in tenant) requesting Mail.Read, Mail.Send, and offline_access. | For OAuth consent alerts, I check publisher verification, app age, scopes, and user role: if an unverified new app gains Mail.Read/Mail.Send and offline_access—especially after an external link click or on an HR mailbox—I mark TP/high and escalate immediately. |

## Alerts where I disagree with the key
None. On review I agree with the key's verdicts. ALR-0026 was the closest call (BTP vs FP); it is listed under group 2 below.

### Other wrong calls (grouped)

**1. Real attacks I closed as BTP or FP (10):** ALR-0025, 0005, 0034, 0007, 0021, 0015, 0028, 0036, 0040, 0033
Lesson: Don't dismiss alerts just because a tool blocked, scanned, or staged something; check context and indicators carefully (for example, `ALR-0025` had `d.exe` doing `memory-read` on `lsass.exe` on `BW-LT-112`, `ALR-0028` showed `fdavis` uploading `4.2GB` with `212` `Customer-Confidential` files matched days after submitting resignation, and `ALR-0036` showed `23` lockouts from `198.51.100.66` against OWA). Blocked or quarantined attacks (`ALR-0007`, `ALR-0015`, `ALR-0040`) are still TP: blocking lowers the severity and removes the need to escalate, but it does not change the verdict.

**2. Benign activity I called TP (6):** ALR-0006, 0026, 0004, 0032, 0010, 0020
Lesson: Verify baseline behavior, signed/expected paths, and supporting tickets before calling a true positive, like `ALR-0006` (`svc_sccm` inventory script matching a 60-day daily pattern with no network activity), `ALR-0004` (`akim` interactive logons matching helpdesk ticket `HD-2291` after returning from leave), and `ALR-0020` (`pnovak` MFA timeouts noted in `#it-help`).

- **ALR-0026 (LSASS memory access on BW-LT-044):** In Shift 1 I called this TP/critical and escalated it, which was wrong. On review I agree with the key's FP: the rule should have excluded our own sensor. In `ALR-0026`, `C:\Program Files\EDRVendor\sensor.exe` (signed by the EDR vendor) opened `lsass.exe` with `access=query-limited` in `Sysmon EID 10` across 118 other hosts (119 total) following a fleet-wide EDR update the night before, rather than performing credential-dumping memory reads.

**3. BTP vs FP mix-ups, both benign (5):** ALR-0011, 0031, 0018, 0029, 0037
Lesson: Before choosing BTP or FP, I ask whether the rule worked correctly on authorised activity, or whether it should not have fired at all. BTP (rule correct, activity authorised): `ALR-0011` with approved change `CHG-0412`, `ALR-0031` with `FinanceRefresh.bat` seen monthly on 9 finance hosts, and `ALR-0018` forwarding to contracted vendor `pager-service.example.com`. FP (rule logic needs an exclusion or is catching a non-security event): `ALR-0029` uploading to the company's own sanctioned ShareFile tenant, and `ALR-0037` hitting old credentials after ticket `HD-2298`, which is an operational issue for the app owner, not IR.

**4. Correct verdict, but escalated when not needed (4):** ALR-0002, 0013, 0022, 0024
Lesson: A true or expected event doesn't automatically need escalation when authorized context explains it cleanly, such as `ALR-0002` (`rpatel` on `BW-LT-101` via EU VPN exit `198.51.100.14`), `ALR-0013` (`BW-SCAN01` on its Tuesday scan), `ALR-0022` (`NightlyBackupVerify` under `CHG-0415`), and `ALR-0024` (`kiosk_demo` under ticket `HD-2304`).

## Alerts that belonged to the same incident
- Reconstructed four multi-alert attack chains ordered by log-snippet timestamps and mapped to MITRE ATT&CK v19 in [`docs/attack_chains.md`](attack_chains.md) (Chain 1: `BW-LT-033` / `jnguyen`; Chain 2: `BW-LT-112` / `ejones` & `adm_kowalski` -> `BW-SRV-DB02`; Chain 3: `BW-LT-066` / `bsmith` -> `BW-DC01`; Chain 4: `BW-LT-019` / `tbrooks`).

## Tuning ideas noted during the shift
| Rule | Problem | Suggested change |
|---|---|---|
| Impossible travel sign-in (ALR-0002) | Fires when `rpatel` logs in from `10.20.6.12` (San Jose, `BW-LT-101`) and `198.51.100.14` (Frankfurt, `BW-LT-101`) 20 minutes apart, where `198.51.100.14` is listed as the corporate VPN EU exit node. | Exclude verified corporate VPN egress IPs (such as `198.51.100.14`) for managed devices (`BW-LT-101`) when expected by user role/VPN profile. |
| Port scan detected (internal) (ALR-0013) | Alerts on `10.20.1.50` (`BW-SCAN01`) scanning `10.20.0.0/16` (ports 1-1024) on Tuesday during its scheduled weekly authenticated scan (`09:00`). | Suppress alerts from `BW-SCAN01` (`10.20.1.50`) during its scheduled weekly authenticated scan window. |
| LSASS memory access (ALR-0026) | Fires when vendor-signed `C:\Program Files\EDRVendor\sensor.exe` opens `lsass.exe` with `access=query-limited` (`Sysmon EID 10`) across 119 hosts after a fleet-wide EDR update. | Allowlist signed `EDRVendor\sensor.exe` for `query-limited` access while alerting on `memory-read` handles or unsigned binaries. |
| Web attack signatures on public site (ALR-0016) | WAF policy on `app.brightwave.example.com` (`/api/v1/reports`) is in detection-only mode (`action=alert-only`), allowing SQLi requests to return HTTP `200` with ~1.9 MB average responses. | Move production `/api` WAF SQLi rules from detection-only to blocking mode after checking for client impact. |

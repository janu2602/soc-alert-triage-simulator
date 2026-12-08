# Attack chains: Shift 1 (2026-03-10 queue)

Method: grouped alerts by host and user, then ordered them by the timestamps inside the log snippets (not the alert creation time), and mapped each step to a MITRE ATT&CK tactic and technique (ATT&CK v19).

## Chain 1: BW-LT-033 / jnguyen (macro document to C2)

| Time | Alert | What happened | Tactic | Technique ID |
|---|---|---|---|---|
| 08:10 | ALR-0005 | jnguyen received 'Updated_PO_3381.docm' from an external sender and opened it in WINWORD.EXE | Initial Access | T1566.001 |
| 08:14 | ALR-0005 | PowerShell with encoded command | Execution | T1059.001 |
| 08:16 | ALR-0038 | Endpoint protection tampering (Defender real-time protection disabled) | Defense Evasion | T1685 (was T1562.001) |
| 08:42 | ALR-0009 | DNS query to rare domain (beaconing) | Command and Control | T1071.004 |

**Story:** A user opened a malicious Word macro document ('Updated_PO_3381.docm'), which ran hidden PowerShell, switched off Defender real-time protection, and then the malware started beaconing via DNS queries to a rare domain.

## Chain 2: BW-LT-112 / ejones / adm_kowalski / BW-SRV-DB02 (credential theft to lateral movement)

| Time | Alert | What happened | Tactic | Technique ID |
|---|---|---|---|---|
| 09:30–09:31 | ALR-0025 | Browser-downloaded d.exe opened a memory-read handle to lsass.exe on BW-LT-112 | Credential Access | T1003.001 |
| 09:38 | ALR-0012 | EventID 4648 explicit credentials used for adm_kowalski on BW-LT-112 | Privilege Escalation (Valid Accounts: Domain Accounts) | T1078.002 |
| 09:40 | ALR-0012 | PSEXESVC installed on BW-SRV-DB02 from BW-LT-112 | Lateral Movement | T1021.002 |
| 09:52 | ALR-0027 | Windows Security audit log cleared on BW-SRV-DB02 (EventID 1102) | Defense Evasion | T1685.005 (was T1070.001) |

**Story:** ejones's laptop downloaded d.exe through the browser, which dumped adm_kowalski's cached credentials from LSASS (left over when adm_kowalski logged on two days ago to install software); the attacker then used those admin credentials via PsExec to move laterally onto the database server and cleared the Windows Security event log to hide.

**Root cause / recommendation:** domain admin credentials were cached on a user laptop. Admins should not log on to user workstations with domain admin accounts (tiered admin accounts, LAPS for local admin).

## Chain 3: bsmith / BW-LT-066 (10.20.7.88) to BW-DC01 (discovery to Kerberoasting)

| Time | Alert | What happened | Tactic | Technique ID |
|---|---|---|---|---|
| 10:02 | ALR-0034 | certutil used to download file (ns.dat saved to Temp\ns.exe) | Command and Control (Ingress Tool Transfer) | T1105 |
| 10:05 | ALR-0014 | ns.exe on BW-LT-066 / 10.20.7.88 scanned 240 IPs on ports 445, 3389, 22 | Discovery | T1046 |
| 10:15 | ALR-0035 | 46 RC4-encrypted TGS tickets requested for service accounts on BW-DC01 | Credential Access | T1558.003 |

**Story:** Activity under bsmith's account on customer success laptop BW-LT-066 (10.20.7.88) downloaded ns.dat as Temp\ns.exe via certutil.exe, scanned 240 internal hosts on ports 445, 3389, and 22, and requested 46 RC4-encrypted Kerberos service tickets for service accounts on BW-DC01 (Kerberoasting).

**Open question for Tier 2:** How did the attacker gain initial access to BW-LT-066 or bsmith's account before certutil.exe executed at 10:02 (no Initial Access alert in queue)?

## Chain 4: BW-LT-019 / tbrooks (credential stealer with dual persistence)

| Time | Alert | What happened | Tactic | Technique ID |
|---|---|---|---|---|
| 08:21 | ALR-0008 / ALR-0021 | Registry Run key ('Updater') and scheduled task ('GoogleUpdaterTaskUser') created pointing to unsigned AppData\Roaming\upd\svch0st.exe | Persistence | T1547.001, T1053.005 |
| 08:22 | ALR-0008 | AV detected Trojan:Win32/CredStealer (svch0st.exe) with remediation_failed (repeated at 08:24 and 08:27) | Credential Access | T1555 |
| 08:25 | ALR-0008 | svch0st.exe made outbound HTTPS connection to 198.51.100.200:443 (Sysmon EID 3) | Command and Control | T1071.001 |

**Story:** On finance manager tbrooks's laptop BW-LT-019, unsigned credential stealer svch0st.exe established dual persistence via a HKCU Run key and a logon scheduled task, survived three failed AV remediation attempts, and communicated outbound over HTTPS to 198.51.100.200:443.

**Open question for Tier 2:** How was svch0st.exe initially delivered onto BW-LT-019 prior to 08:21?

## Same user, not the same incident

- ALR-0001 and ALR-0026 (both mchen): No. ALR-0026 on BW-LT-044 was caused by the legitimate vendor-signed EDR agent (C:\Program Files\EDRVendor\sensor.exe) performing query-limited checks on lsass.exe across 119 hosts after a fleet-wide overnight update. It is unrelated to mchen's cloud mailbox BEC compromise in ALR-0001.

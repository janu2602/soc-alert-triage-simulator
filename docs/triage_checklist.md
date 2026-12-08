# My Triage Checklist

## Before deciding

1. **What is the rule trying to detect?** Look up the MITRE ATT&CK technique by *behaviour* (not by habit or guessing `T1110`—check credential access, defense evasion, remote services, valid accounts, etc.).

2. **Who is the user, and what is their job?** Check role, privileges (standard user vs. admin/service account), and whether they are active or offboarded.

3. **What is the host?** Laptop, workstation, or server; managed vs. unmanaged; how critical is it to Brightwave Labs?

4. **Is there a ticket or change record?** Is there an approved change window or maintenance ticket explaining the activity?

5. **Is the source internal, corporate VPN, or external?** Check IP reputation, geolocation, and whether the source is a known corporate egress/VPN IP.

6. **Are there other alerts today for this host or user?** Correlate across hosts, users, and timestamps—if multiple alerts link up, treat it as part of a chain and raise severity/escalation scrutiny.

7. **What would I need to see to call this benign, and do I see it?** Don't assume authorization or rule bugs without evidence in the logs.

## Verdict rules

- **TP (True Positive)** = Malicious activity or a genuine policy violation (e.g., unticketed internet RDP as built-in admin, or real tampering/credential access). A TP isn't always escalated if low-severity/contained, so match severity and escalation to the actual risk.

- **BTP (Benign True Positive)** = The detection rule fired as designed on real behaviour, *and* there is clear evidence/proof that the activity was authorised (e.g., approved IT change window).

- **FP (False Positive)** = The rule logic itself is flawed or missing context for the event (e.g., impossible travel triggered because the second hop is Brightwave's own VPN exit)—not a label for "I'm not sure."

## How I set severity

- Critical: Active attack chain, privileged/admin or critical server/host impacted, or credentials/identity at clear risk.

- High: Confirmed malicious or policy-breaking activity with meaningful impact or exposure that needs urgent attention.

- Medium: Suspicious or policy-relevant activity with limited scope, partial containment, or unclear impact.

- Low: Contained, low-impact, or minor policy/tooling activity (for example, blocked scans or quarantined low-risk items).

- Informational: Rule noise or missing tuning context where nothing harmful occurred.

## When I escalate

- Escalate when: The activity is confirmed malicious and still active, targets high-value systems/identities, or breaks policy and cannot be verified as authorised from the alert context.

- Close with a note when: The activity is blocked or quarantined with no further risk, proven authorised (BTP), or an FP/noise best handled via rule tuning.

## Time box

- If stuck for more than 5 minutes, make my best call and write the uncertainty in the note.

## Before pressing Enter

- Do my five answers (verdict, severity, ATT&CK technique, escalate `y/n`, and one-line note) agree with each other?

- Does my note cite a specific log line or concrete indicator rather than a vague impression?

## Lessons from my warm-up

- Only mark activity as BTP when there is clear proof it was authorised; otherwise evaluate it on the evidence.

- No ticket or change record means it can't be BTP. If I can't verify it, I escalate.

- Before escalating location-based alerts, check whether either IP is a known corporate egress.

- Look up the ATT&CK technique by the actual behaviour observed (including current IDs) rather than defaulting to a familiar guess, and align severity with real impact.

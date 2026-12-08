#!/usr/bin/env python3
"""Alert triage shift simulator.

Presents synthetic alerts in priority order (tool severity, then age) and
records your decision for each one: verdict, severity, ATT&CK technique,
escalate yes/no and notes, with start/finish timestamps.

Interactive:
    python triage.py --analyst janaki
    python triage.py --analyst janaki --limit 10        # short practice run
    python triage.py --resume results/shift_XXXX.json   # continue a shift

Non-interactive (testing, or replaying decisions you wrote in a file):
    python triage.py --answers data/sample_answers.json --analyst test

Output: results/shift_<timestamp>.json, which score_shift.py reads.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timedelta
from pathlib import Path

HERE = Path(__file__).resolve().parent
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
VERDICTS = {"TP": "true positive (malicious or policy-violating)",
            "BTP": "benign true positive (rule correct, activity authorised)",
            "FP": "false positive (rule logic wrong for this event)"}
SEVERITIES = list(SEV_ORDER)
TECH_RE = re.compile(r"^T\d{4}(\.\d{3})?$")


def load_alerts(path: Path) -> list[dict]:
    alerts = json.loads(path.read_text(encoding="utf-8"))
    # Priority order: highest tool severity first, oldest first inside a band.
    # TODO (Janaki): add asset criticality to the sort (e.g. servers first).
    return sorted(alerts, key=lambda a: (SEV_ORDER.get(a["tool_severity"], 9), a["created"]))


def show(alert: dict, pos: int, total: int) -> None:
    print("\n" + "=" * 78)
    print(f"[{pos}/{total}] {alert['alert_id']}  {alert['rule']}")
    print(f"tool severity: {alert['tool_severity']}   created: {alert['created']}")
    print(f"host: {alert['host']}   user: {alert['user']}")
    print(f"summary: {alert['summary']}")
    print("-- log snippets --")
    for line in alert["log_snippets"]:
        print(f"  {line}")
    print(f"-- context --\n  {alert['context']}")
    print("=" * 78)


def ask(prompt: str, valid=None, pattern=None, allow_blank=False) -> str:
    while True:
        try:
            val = input(prompt).strip()
        except EOFError:
            print("\ninput closed, saving progress")
            raise KeyboardInterrupt
        if not val and allow_blank:
            return ""
        if valid and val.lower() in {v.lower() for v in valid}:
            return next(v for v in valid if v.lower() == val.lower())
        if pattern and pattern.match(val.upper()):
            return val.upper()
        if not valid and not pattern and val:
            return val
        print(f"  invalid. expected: {', '.join(valid) if valid else 'format like T1059.001'}")


def triage_interactive(alert: dict) -> dict:
    started = datetime.now()
    print("verdicts: " + "; ".join(f"{k} = {v}" for k, v in VERDICTS.items()))
    verdict = ask("verdict [TP/BTP/FP]: ", valid=list(VERDICTS))
    severity = ask(f"your severity [{'/'.join(SEVERITIES)}]: ", valid=SEVERITIES)
    technique = ask("ATT&CK technique the rule is looking for (e.g. T1110.003): ", pattern=TECH_RE)
    escalate = ask("escalate to Tier 2 / IR? [y/n]: ", valid=["y", "n"]) == "y"
    notes = ask("notes (evidence that drove the decision): ", allow_blank=True)
    finished = datetime.now()
    return decision(alert, verdict, severity, technique, escalate, notes, started, finished)


def decision(alert, verdict, severity, technique, escalate, notes, started, finished) -> dict:
    return {"alert_id": alert["alert_id"], "rule": alert["rule"], "verdict": verdict,
            "severity": severity, "technique": technique, "escalate": bool(escalate),
            "notes": notes, "started_at": started.isoformat(timespec="seconds"),
            "finished_at": finished.isoformat(timespec="seconds"),
            "triage_seconds": round((finished - started).total_seconds(), 1)}


def validate_answer(aid: str, ans: dict) -> None:
    if ans.get("verdict") not in VERDICTS:
        sys.exit(f"{aid}: verdict must be one of {list(VERDICTS)}")
    if ans.get("severity") not in SEVERITIES:
        sys.exit(f"{aid}: severity must be one of {SEVERITIES}")
    if not TECH_RE.match(str(ans.get("technique", ""))):
        sys.exit(f"{aid}: technique must look like T1234 or T1234.001")
    if not isinstance(ans.get("escalate"), bool):
        sys.exit(f"{aid}: escalate must be true or false")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--alerts", type=Path, default=HERE / "data" / "alerts.json")
    ap.add_argument("--analyst", default="analyst")
    ap.add_argument("--limit", type=int, help="only triage the first N alerts in the queue")
    ap.add_argument("--answers", type=Path,
                    help="JSON file {alert_id: {verdict, severity, technique, escalate, notes, triage_seconds}}; "
                         "runs without prompts")
    ap.add_argument("--resume", type=Path, help="existing shift file to continue")
    ap.add_argument("--outdir", type=Path, default=HERE / "results")
    args = ap.parse_args()

    queue = load_alerts(args.alerts)
    if args.limit:
        queue = queue[: args.limit]

    if args.resume:
        shift = json.loads(args.resume.read_text(encoding="utf-8"))
        out = args.resume
    else:
        args.outdir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        out = args.outdir / f"shift_{args.analyst}_{stamp}.json"
        shift = {"analyst": args.analyst, "shift_started": datetime.now().isoformat(timespec="seconds"),
                 "mode": "answers-file" if args.answers else "interactive", "decisions": []}
    done = {d["alert_id"] for d in shift["decisions"]}

    try:
        if args.answers:
            answers = json.loads(args.answers.read_text(encoding="utf-8"))
            clock = datetime.now()
            for alert in queue:
                aid = alert["alert_id"]
                if aid in done or aid not in answers:
                    continue
                ans = answers[aid]
                validate_answer(aid, ans)
                secs = float(ans.get("triage_seconds", 0))
                # Simulated clock so time metrics are meaningful in replay mode.
                start, clock = clock, clock + timedelta(seconds=secs)
                shift["decisions"].append(decision(alert, ans["verdict"], ans["severity"],
                                                   ans["technique"].upper(), ans["escalate"],
                                                   ans.get("notes", ""), start, clock))
        else:
            todo = [a for a in queue if a["alert_id"] not in done]
            print(f"{len(todo)} alerts in queue. Ctrl+C saves progress and exits.")
            for i, alert in enumerate(todo, start=1):
                show(alert, i, len(todo))
                shift["decisions"].append(triage_interactive(alert))
                out.write_text(json.dumps(shift, indent=2), encoding="utf-8")  # save after every alert
    except KeyboardInterrupt:
        print("\nstopped early")

    shift["shift_ended"] = datetime.now().isoformat(timespec="seconds")
    shift["queue_size"] = len(queue)
    out.write_text(json.dumps(shift, indent=2), encoding="utf-8")
    print(f"\nrecorded {len(shift['decisions'])}/{len(queue)} decisions -> {out}")
    print(f"next: python score_shift.py {out}")


if __name__ == "__main__":
    main()

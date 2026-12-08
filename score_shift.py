#!/usr/bin/env python3
"""Score a triage shift against the answer key.

    python score_shift.py results/shift_janaki_20260310_070000.json
    python score_shift.py results/shift_X.json --report results/score.md --show-rationale

Metrics:
  verdict accuracy        exact match on TP / BTP / FP
  malicious-vs-benign     TP vs (BTP or FP); confusing BTP with FP is a smaller error
  severity accuracy       exact, and "within one level"
  technique accuracy      exact (key technique or one listed as also acceptable), or same
                          parent technique (T1110 vs T1110.003)
  escalation              missed escalations (worst error), unnecessary escalations
  mean / median time to triage, and untriaged alerts left in the queue
"""
from __future__ import annotations

import argparse
import json
import statistics
from pathlib import Path

HERE = Path(__file__).resolve().parent
SEVS = ["informational", "low", "medium", "high", "critical"]


def parent(t: str) -> str:
    return t.split(".")[0].upper()


def score(shift: dict, key: dict) -> dict:
    rows, missed, unnecessary = [], [], []
    for d in shift["decisions"]:
        k = key.get(d["alert_id"])
        if not k:
            continue
        # the key may list other reasonable techniques in "also_accept"
        accepted = {k["technique"].upper()} | {t.upper() for t in k.get("also_accept", [])}
        sev_gap = abs(SEVS.index(d["severity"]) - SEVS.index(k["severity"]))
        row = {
            "alert_id": d["alert_id"], "rule": d["rule"],
            "verdict_ok": d["verdict"] == k["verdict"],
            "malicious_ok": (d["verdict"] == "TP") == (k["verdict"] == "TP"),
            "sev_exact": sev_gap == 0, "sev_close": sev_gap <= 1,
            "tech_exact": d["technique"].upper() in accepted,
            "tech_parent": parent(d["technique"]) in {parent(t) for t in accepted},
            "esc_ok": d["escalate"] == k["escalate"],
            "yours": d, "key": k,
        }
        if k["escalate"] and not d["escalate"]:
            missed.append(row)
        if d["escalate"] and not k["escalate"]:
            unnecessary.append(row)
        rows.append(row)
    n = len(rows) or 1
    times = [d["triage_seconds"] for d in shift["decisions"]]
    pct = lambda f: round(100 * sum(1 for r in rows if r[f]) / n, 1)
    return {
        "analyst": shift.get("analyst"), "scored": len(rows),
        "queue_size": shift.get("queue_size", len(key)),
        "untriaged": shift.get("queue_size", len(key)) - len(rows),
        "verdict_accuracy_pct": pct("verdict_ok"),
        "malicious_vs_benign_accuracy_pct": pct("malicious_ok"),
        "severity_exact_pct": pct("sev_exact"), "severity_within_one_pct": pct("sev_close"),
        "technique_exact_pct": pct("tech_exact"), "technique_parent_pct": pct("tech_parent"),
        "escalation_accuracy_pct": pct("esc_ok"),
        "missed_escalations": len(missed), "unnecessary_escalations": len(unnecessary),
        "mean_time_to_triage_s": round(statistics.mean(times), 1) if times else 0,
        "median_time_to_triage_s": round(statistics.median(times), 1) if times else 0,
        "total_triage_minutes": round(sum(times) / 60, 1),
        "_rows": rows, "_missed": missed, "_unnecessary": unnecessary,
    }


def to_markdown(s: dict, show_rationale: bool) -> str:
    out = [f"# Shift score: {s['analyst']}", "",
           "| Metric | Value |", "|---|---|"]
    for k, v in s.items():
        if not k.startswith("_") and k != "analyst":
            out.append(f"| {k.replace('_', ' ')} | {v} |")
    out += ["", "## Missed escalations (fix these first)", ""]
    out += [f"- **{r['alert_id']}** {r['rule']}: you said {r['yours']['verdict']}/{r['yours']['severity']}. "
            f"Key: {r['key']['verdict']}/{r['key']['severity']}. {r['key']['rationale']}"
            for r in s["_missed"]] or ["None."]
    out += ["", "## Unnecessary escalations", ""]
    out += [f"- **{r['alert_id']}** {r['rule']}: {r['key']['rationale']}" for r in s["_unnecessary"]] or ["None."]
    out += ["", "## Per-alert results", "",
            "| Alert | Rule | Verdict (you/key) | Severity (you/key) | Technique (you/key) | Escalate (you/key) | Secs |",
            "|---|---|---|---|---|---|---|"]
    mark = lambda ok: "" if ok else " X"
    for r in s["_rows"]:
        y, k = r["yours"], r["key"]
        out.append(f"| {r['alert_id']} | {r['rule']} | {y['verdict']}/{k['verdict']}{mark(r['verdict_ok'])} "
                   f"| {y['severity']}/{k['severity']}{mark(r['sev_close'])} "
                   f"| {y['technique']}/{k['technique']}{mark(r['tech_parent'])} "
                   f"| {'Y' if y['escalate'] else 'N'}/{'Y' if k['escalate'] else 'N'}{mark(r['esc_ok'])} "
                   f"| {y['triage_seconds']} |")
    if show_rationale:
        out += ["", "## Rationale for every alert", ""]
        out += [f"- **{r['alert_id']}** ({r['key']['verdict']}, {r['key']['severity']}, "
                f"{r['key']['technique']}): {r['key']['rationale']}" for r in s["_rows"]]
    out += ["", "Note: the key is one reasonable analyst's view. If you disagree, write down why with "
            "evidence from the log snippets. Defending a call is an interview skill.", ""]
    return "\n".join(out)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("shift", type=Path, help="shift JSON written by triage.py")
    ap.add_argument("--key", type=Path, default=HERE / "answer_key" / "answer_key.json")
    ap.add_argument("--report", type=Path, help="markdown report path (default: next to shift file)")
    ap.add_argument("--show-rationale", action="store_true",
                    help="include the rationale for every alert, not just the ones you missed")
    args = ap.parse_args()

    if not args.key.exists():
        raise SystemExit(f"answer key not found: {args.key}\n"
                         "The answer_key/ folder is kept out of the public GitHub repo on purpose. "
                         "Score from your local copy of the project, or pass --key <path>.")
    s = score(json.loads(args.shift.read_text(encoding="utf-8")),
              json.loads(args.key.read_text(encoding="utf-8")))
    for k, v in s.items():
        if not k.startswith("_"):
            print(f"{k:36} {v}")
    report = args.report or args.shift.with_suffix(".score.md")
    report.write_text(to_markdown(s, args.show_rationale), encoding="utf-8")
    print(f"\nreport -> {report}")
    # Janaki's extension: append one line per scored shift to results/history.csv
    import csv
    from datetime import datetime
    history = args.shift.parent / "history.csv"
    fields = ["scored_at", "shift_file", "analyst", "scored",
              "verdict_accuracy_pct", "malicious_vs_benign_accuracy_pct",
              "severity_exact_pct", "technique_exact_pct",
              "escalation_accuracy_pct", "missed_escalations",
              "unnecessary_escalations", "mean_time_to_triage_s"]
    new_file = not history.exists()
    with history.open("a", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        if new_file:
            writer.writeheader()
        writer.writerow({"scored_at": datetime.now().isoformat(timespec="seconds"),
                         "shift_file": args.shift.name, **s})
    print(f"history -> {history}")


if __name__ == "__main__":
    main()

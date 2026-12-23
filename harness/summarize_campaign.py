#!/usr/bin/env python3
"""Phase 2 Task C4 — per algorithm/mode summary table from the Task C
fault-injection campaign (results/raw/task_c_campaign.csv, produced by
harness/qemu_inject.py). Writes results/task_c_summary.csv and prints a
human-readable table.
"""
import csv
import os
import sys
from collections import defaultdict

csv.field_size_limit(sys.maxsize)

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
IN_CSV = os.path.join(REPO, "results", "raw", "task_c_campaign.csv")
OUT_CSV = os.path.join(REPO, "results", "task_c_summary.csv")


def main():
    counts = defaultdict(lambda: {"n": 0, "crashed": 0, "released_wrong": 0,
                                   "released_correct": 0, "ambiguous": 0})

    with open(IN_CSV, newline="") as f:
        for row in csv.DictReader(f):
            key = (row["algorithm"], row["mode"])
            c = counts[key]
            c["n"] += 1
            crashed = row["crashed"] == "True"
            released = row["sig_released"] == "True"
            valid = row["verify_ok"] == "True"
            if crashed:
                c["crashed"] += 1
            elif released and valid:
                c["released_correct"] += 1
            elif released and not valid:
                c["released_wrong"] += 1
            else:
                # Neither a crash signal nor a printed signature was observed
                # within the timeout (e.g. GDB's "continue" returned without
                # "exited normally" or "Program received signal" in its
                # transcript). Reported as its own bucket rather than folded
                # into "crashed", since the process was not confirmed to have
                # actually terminated abnormally. See phase2_taskC_summary.md.
                c["ambiguous"] += 1

    fields = ["algorithm", "mode", "n_trials", "pct_crashed",
              "pct_released_wrong_signature", "pct_released_correct_signature",
              "pct_ambiguous"]
    rows = []
    for (algo, mode), c in sorted(counts.items()):
        n = c["n"]
        rows.append({
            "algorithm": algo,
            "mode": mode,
            "n_trials": n,
            "pct_crashed": round(100 * c["crashed"] / n, 1),
            "pct_released_wrong_signature": round(100 * c["released_wrong"] / n, 1),
            "pct_released_correct_signature": round(100 * c["released_correct"] / n, 1),
            "pct_ambiguous": round(100 * c["ambiguous"] / n, 1),
        })

    os.makedirs(os.path.dirname(OUT_CSV), exist_ok=True)
    with open(OUT_CSV, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)

    print(f"{'algorithm':<10} {'mode':<10} {'n':>5} {'crashed%':>9} {'wrong_sig%':>11} "
          f"{'correct_sig%':>13} {'ambiguous%':>11}")
    for r in rows:
        print(f"{r['algorithm']:<10} {r['mode']:<10} {r['n_trials']:>5} "
              f"{r['pct_crashed']:>9} {r['pct_released_wrong_signature']:>11} "
              f"{r['pct_released_correct_signature']:>13} {r['pct_ambiguous']:>11}")
    print(f"\nWrote {OUT_CSV}")


if __name__ == "__main__":
    main()

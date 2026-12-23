#!/usr/bin/env python3
"""
Phase 2 Task H (partial): two core figures, built directly from this
project's own data files -- no hand-typed numbers. Each figure's exact
source data is saved alongside it as a CSV, in this directory.

Figure 1: orbit x algorithm risk table -- lambda (expected key-leaking
signatures/year) at the typical SEU-rate x typical signing-rate scenario,
from results/risk_model.csv (built by analysis/risk_model.py).

Figure 2: per-algorithm "exploitable fraction" bar chart --
P(exploitable | released invalid signature), under this project's REAL
random-fault campaigns (Task C/C2/D/D2), per algorithm, with 95% Wilson
confidence intervals where measurable, and ML-DSA shown as "not
measurable" rather than fabricated.

Run from the repo root: python paper/figures/make_figures.py
"""
import csv
import math
import os

import matplotlib.pyplot as plt

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
FIG_DIR = os.path.dirname(os.path.abspath(__file__))


def wilson_ci(successes, n, z=1.96):
    if n == 0:
        return (float("nan"), float("nan"))
    p = successes / n
    denom = 1 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    half = (z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))) / denom
    return (max(0.0, center - half), min(1.0, center + half))


# ---------------------------------------------------------------------------
# Figure 1: orbit x algorithm risk table (lambda, typical scenario)
# ---------------------------------------------------------------------------
def figure1_risk_table():
    with open(os.path.join(ROOT, "results", "risk_model.csv"), newline="") as f:
        rows = list(csv.DictReader(f))

    orbits = ["LEO", "GEO", "LUNAR"]
    algos = ["rsa_crt", "ecdsa", "ed25519", "mldsa"]
    cell = {}
    for r in rows:
        if r["model_type"] != "poisson_lambda":
            continue
        if r.get("seu_scenario") == "typ" and r.get("n_sign_scenario") == "typ":
            cell[(r["orbit"], r["algorithm"])] = r["lambda_per_year"]

    # Save exact source data for this figure.
    src_path = os.path.join(FIG_DIR, "fig1_risk_table_source.csv")
    with open(src_path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["orbit", "algorithm", "lambda_per_year_typ_scenario"])
        for o in orbits:
            for a in algos:
                w.writerow([o, a, cell.get((o, a), "NOT_MEASURABLE")])

    # Build a numeric grid for display: log10(lambda) where numeric,
    # NaN (shown as hatched/gray) where NOT_MEASURABLE or zero.
    fig, ax = plt.subplots(figsize=(7, 4.2))
    grid = []
    annot = []
    for o in orbits:
        row_vals, row_annot = [], []
        for a in algos:
            v = cell.get((o, a))
            if v in (None, "NOT_MEASURABLE"):
                row_vals.append(float("nan"))
                row_annot.append("N/M")
            else:
                v = float(v)
                if v <= 0:
                    row_vals.append(float("nan"))
                    row_annot.append("0\n(measured)")
                else:
                    row_vals.append(math.log10(v))
                    row_annot.append(f"{v:.2e}")
        grid.append(row_vals)
        annot.append(row_annot)

    im = ax.imshow(grid, cmap="YlOrRd", aspect="auto")
    ax.set_xticks(range(len(algos)))
    ax.set_xticklabels(["RSA-CRT", "ECDSA\n(same-r)", "Ed25519", "ML-DSA-44"])
    ax.set_yticks(range(len(orbits)))
    ax.set_yticklabels(orbits)
    ax.set_title("Expected key-leaking signatures/year ($\\lambda$)\n"
                  "typical SEU rate x typical signing rate (1e5 sig/yr)")
    for i in range(len(orbits)):
        for j in range(len(algos)):
            ax.text(j, i, annot[i][j], ha="center", va="center", fontsize=9,
                    color="black" if not math.isnan(grid[i][j]) else "gray")
    cbar = fig.colorbar(im, ax=ax)
    cbar.set_label("log10(lambda/year)")
    plt.tight_layout()
    out_path = os.path.join(FIG_DIR, "fig1_risk_table.png")
    plt.savefig(out_path, dpi=150)
    plt.close()
    print(f"-> {out_path}\n-> {src_path}")


# ---------------------------------------------------------------------------
# Figure 2: per-algorithm exploitable-fraction bar chart
# ---------------------------------------------------------------------------
def figure2_exploitable_fraction():
    # RSA-CRT: from the real Task C2a Unicorn campaign.
    with open(os.path.join(ROOT, "results", "raw", "task_c2a_rsa_campaign.csv"), newline="") as f:
        rows = list(csv.DictReader(f))
    invalid = [r for r in rows if r["attack_result"] in ("full", "none")]
    s, n = sum(1 for r in invalid if r["attack_result"] == "full"), len(invalid)
    rsa = {"s": s, "n": n, "p": s / n, "ci": wilson_ci(s, n)}

    # ECDSA (same-r precondition only) and Ed25519: combined Task D + D2 logs.
    combined = {}
    for fname in ("task_d_attack_log.csv", "task_d2_attack_log.csv"):
        path = os.path.join(ROOT, "results", "raw", fname)
        if not os.path.exists(path):
            continue
        with open(path, newline="") as f:
            for row in csv.DictReader(f):
                t = row["target"]
                combined.setdefault(t, {"n": 0, "full": 0})
                combined[t]["n"] += 1
                if row["key_recovered"] == "full":
                    combined[t]["full"] += 1

    def merge(keys):
        n = sum(combined.get(k, {"n": 0})["n"] for k in keys)
        s = sum(combined.get(k, {"full": 0})["full"] for k in keys)
        return {"s": s, "n": n, "p": (s / n if n else float("nan")), "ci": wilson_ci(s, n)}

    ed25519 = merge(["ed25519_det"])
    ecdsa = merge(["ecdsa_det", "ecdsa_hedged"])

    data = [
        ("RSA-CRT", rsa, "measured"),
        ("ECDSA\n(same-r precond.)", ecdsa, "measured"),
        ("Ed25519", ed25519, "measured"),
        ("ML-DSA-44", None, "not measurable"),
    ]

    src_path = os.path.join(FIG_DIR, "fig2_exploitable_fraction_source.csv")
    with open(src_path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["algorithm", "n_released_invalid", "n_exploitable", "p_exploitable",
                    "ci95_low", "ci95_high", "status"])
        for label, d, status in data:
            if d is None:
                w.writerow([label.replace("\n", " "), "", "", "", "", "", status])
            else:
                w.writerow([label.replace("\n", " "), d["n"], d["s"], d["p"],
                            d["ci"][0], d["ci"][1], status])

    fig, ax = plt.subplots(figsize=(7, 4.5))
    labels = [d[0] for d in data]
    heights = [d[1]["p"] if d[1] else 0 for d in data]
    colors = ["#c0392b" if d[1] else "#bdbdbd" for d in data]
    bars = ax.bar(labels, heights, color=colors)
    for i, (label, d, status) in enumerate(data):
        if d is not None:
            lo, hi = d["ci"]
            err_lo = max(0, d["p"] - lo)
            err_hi = max(0, hi - d["p"])
            ax.errorbar(i, d["p"], yerr=[[err_lo], [err_hi]], fmt="none",
                        ecolor="black", capsize=4)
            ax.text(i, d["p"] + err_hi + 0.03, f"{d['s']}/{d['n']}", ha="center", fontsize=9)
        else:
            ax.text(i, 0.03, "NOT\nMEASURABLE", ha="center", fontsize=9, color="dimgray")
    ax.set_ylim(0, 1.15)
    ax.set_ylabel("P(exploitable | released invalid signature)")
    ax.set_title("Exploitable fraction under REAL RANDOM single-bit faults\n"
                  "(Task C/C2/D/D2 campaigns; error bars = 95% Wilson CI)")
    plt.tight_layout()
    out_path = os.path.join(FIG_DIR, "fig2_exploitable_fraction.png")
    plt.savefig(out_path, dpi=150)
    plt.close()
    print(f"-> {out_path}\n-> {src_path}")


if __name__ == "__main__":
    figure1_risk_table()
    figure2_exploitable_fraction()

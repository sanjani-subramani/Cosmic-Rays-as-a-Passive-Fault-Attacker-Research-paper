#!/usr/bin/env python3
"""
Phase 2 Task H: four core figures, built directly from this project's own
data files -- no hand-typed numbers. Each figure's exact source data is
saved alongside it as a CSV, in this directory.

Figure 1: orbit x algorithm risk table -- lambda (expected key-leaking
signatures/year) at the typical SEU-rate x typical signing-rate scenario,
from results/risk_model.csv (built by analysis/risk_model.py).

Figure 2: per-algorithm "exploitable fraction" bar chart --
P(exploitable | released invalid signature), under this project's REAL
random-fault campaigns (Task C/C2/D/D2), per algorithm, with 95% Wilson
confidence intervals where measurable, and ML-DSA shown as "not
measurable" rather than fabricated.

Figure 3 (Task H finish): RSA-CRT countermeasure comparison -- residual
P(exploitable|fault) and overhead, from results/countermeasures.csv.

Figure 4 (Task H finish): risk sensitivity -- lambda vs N_sign/year and
vs b_bits multiplier, from results/sensitivity.csv.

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


def figure3_countermeasure_comparison():
    path = os.path.join(ROOT, "results", "countermeasures.csv")
    with open(path, newline="") as f:
        rows = list(csv.DictReader(f))

    src_path = os.path.join(FIG_DIR, "fig3_countermeasure_comparison_source.csv")
    with open(src_path, "w", newline="") as fo, open(path, newline="") as fi:
        fo.write(fi.read())

    labels = {
        "baseline": "Baseline\n(no countermeasure)",
        "verify_before_release": "Verify-\nbefore-release",
        "redundant_computation": "Redundant\ncomputation",
        "ecc_memory": "Simulated\nSEC ECC memory",
    }
    order = ["baseline", "verify_before_release", "redundant_computation", "ecc_memory"]
    rows_by_name = {r["countermeasure"]: r for r in rows}

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10, 4.5))

    p_vals = [float(rows_by_name[n]["p_exploitable_given_fault"]) for n in order]
    ci_lo = [float(rows_by_name[n]["p_exploitable_ci95_low"]) for n in order]
    ci_hi = [float(rows_by_name[n]["p_exploitable_ci95_high"]) for n in order]
    err_lo = [max(0, p - lo) for p, lo in zip(p_vals, ci_lo)]
    err_hi = [max(0, hi - p) for p, hi in zip(p_vals, ci_hi)]
    bars1 = ax1.bar([labels[n] for n in order], p_vals, color="#2c7fb8")
    ax1.errorbar(range(len(order)), p_vals, yerr=[err_lo, err_hi], fmt="none", ecolor="black", capsize=4)
    for i, n in enumerate(order):
        ax1.text(i, p_vals[i] + err_hi[i] + 0.01,
                  f"{rows_by_name[n]['n_exploitable']}/{rows_by_name[n]['n_trials']}",
                  ha="center", fontsize=8)
    ax1.set_ylabel("Residual P(exploitable | fault)")
    ax1.set_title("Residual exploitability\n(replayed on real 2000-trial RSA-CRT campaign)")
    ax1.tick_params(axis="x", labelsize=8)

    overhead_vals = [float(rows_by_name[n]["overhead_value_pct_or_bits"]) for n in order]
    colors = ["#999999", "#de2d26", "#de2d26", "#31a354"]
    ax2.bar([labels[n] for n in order], overhead_vals, color=colors)
    ax2.set_ylabel("Overhead (% instructions, or % extra memory bits for ECC)")
    ax2.set_title("Measured / analytical overhead")
    ax2.tick_params(axis="x", labelsize=8)

    plt.tight_layout()
    out_path = os.path.join(FIG_DIR, "fig3_countermeasure_comparison.png")
    plt.savefig(out_path, dpi=150)
    plt.close()
    print(f"-> {out_path}\n-> {src_path}")


def figure4_risk_sensitivity():
    path = os.path.join(ROOT, "results", "sensitivity.csv")
    with open(path, newline="") as f:
        rows = list(csv.DictReader(f))

    src_path = os.path.join(FIG_DIR, "fig4_risk_sensitivity_source.csv")
    with open(src_path, "w", newline="") as fo, open(path, newline="") as fi:
        fo.write(fi.read())

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11, 4.5))
    colors = {"rsa_crt": "#de2d26", "ecdsa": "#2c7fb8", "ed25519": "#31a354", "mldsa": "#756bb1"}
    label_names = {"rsa_crt": "RSA-CRT", "ecdsa": "ECDSA", "ed25519": "Ed25519", "mldsa": "ML-DSA-44"}

    # Left: lambda vs N_sign/year, GEO orbit (clearest signal), log-log.
    for algo in ["rsa_crt", "ecdsa", "ed25519"]:
        subset = [r for r in rows if r["sweep_variable"] == "n_sign_per_year"
                  and r["orbit"] == "GEO" and r["algorithm"] == algo]
        subset.sort(key=lambda r: float(r["n_sign_per_year"]))
        xs = [float(r["n_sign_per_year"]) for r in subset]
        ys = [max(float(r["lambda_per_year"]), 1e-12) for r in subset]
        ax1.plot(xs, ys, marker="o", color=colors[algo], label=label_names[algo])
    ax1.set_xscale("log")
    ax1.set_yscale("log")
    ax1.set_xlabel("N_sign per year (ASSUMPTION)")
    ax1.set_ylabel("lambda (key-leaking sig/year), GEO")
    ax1.set_title("Sensitivity to signing rate")
    ax1.legend(fontsize=8)
    ax1.grid(True, which="both", alpha=0.2)

    # Right: lambda vs b_bits multiplier, GEO orbit, typical N_sign.
    for algo in ["rsa_crt", "ecdsa", "ed25519"]:
        subset = [r for r in rows if r["sweep_variable"] == "b_bits_multiplier"
                  and r["orbit"] == "GEO" and r["algorithm"] == algo]
        subset.sort(key=lambda r: float(r["b_bits_multiplier"]))
        xs = [float(r["b_bits_multiplier"]) for r in subset]
        ys = [max(float(r["lambda_per_year"]), 1e-12) for r in subset]
        ax2.plot(xs, ys, marker="o", color=colors[algo], label=label_names[algo])
    ax2.set_xscale("log", base=2)
    ax2.set_yscale("log")
    ax2.set_xticks([0.25, 0.5, 1.0, 2.0, 4.0])
    ax2.set_xticklabels(["0.25x", "0.5x", "1x", "2x", "4x"])
    ax2.minorticks_off()
    ax2.set_xlabel("b_bits multiplier of stated ASSUMPTION baseline")
    ax2.set_ylabel("lambda (key-leaking sig/year), GEO, typical N_sign")
    ax2.set_title("Sensitivity to b_bits assumption")
    ax2.legend(fontsize=8)
    ax2.grid(True, which="both", alpha=0.2)

    plt.tight_layout()
    out_path = os.path.join(FIG_DIR, "fig4_risk_sensitivity.png")
    plt.savefig(out_path, dpi=150)
    plt.close()
    print(f"-> {out_path}\n-> {src_path}")


if __name__ == "__main__":
    figure1_risk_table()
    figure2_exploitable_fraction()
    figure3_countermeasure_comparison()
    figure4_risk_sensitivity()

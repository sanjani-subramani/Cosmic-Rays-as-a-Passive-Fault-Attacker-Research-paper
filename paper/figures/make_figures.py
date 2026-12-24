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


def wilson_one_sided_upper(successes, n, z=1.645):
    """One-sided 95% upper confidence bound (Wilson score, z=1.645). Same
    formula as analysis/risk_framing.py's wilson_one_sided_upper, kept in
    sync here so Table 2's per-mode zero-count rows use the identical
    method as Table 1 (results/risk_primary.csv)."""
    if n == 0:
        return float("nan")
    p = successes / n
    denom = 1 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    half = (z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))) / denom
    return min(1.0, center + half)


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


# ---------------------------------------------------------------------------
# Figure 5: fault-outcome breakdown per algorithm/mode
# ---------------------------------------------------------------------------
def _qemu_outcome_counts():
    """Per-target (ecdsa_det, ecdsa_hedged, ed25519_det, mldsa_det,
    mldsa_hedged) outcome counts from the combined Task C + Task C2
    QEMU-ARM campaigns (results/raw/task_c_campaign.csv and
    results/raw/task_c2_qemu_campaign.csv): crashed, no signature released
    without a crash ("no_sig_other"), signature released and valid
    ("no_effect"), and signature released but invalid ("invalid")."""
    agg = {}
    for fname in ("task_c_campaign.csv", "task_c2_qemu_campaign.csv"):
        path = os.path.join(ROOT, "results", "raw", fname)
        with open(path, newline="") as f:
            csv.field_size_limit(10 ** 9)
            for r in csv.DictReader(f):
                t = r["target"]
                agg.setdefault(t, {"n": 0, "crashed": 0, "no_sig_other": 0,
                                    "no_effect": 0, "invalid": 0})
                agg[t]["n"] += 1
                crashed = r["crashed"] == "True"
                released = r["sig_released"] == "True"
                valid = r["verify_ok"] == "True"
                if crashed:
                    agg[t]["crashed"] += 1
                elif not released:
                    agg[t]["no_sig_other"] += 1
                elif valid:
                    agg[t]["no_effect"] += 1
                else:
                    agg[t]["invalid"] += 1
    return agg


def figure5_fault_outcome_breakdown():
    # RSA-CRT: from its own Unicorn campaign (3 categories only; this
    # harness never recorded a "no signature released, no crash" case).
    with open(os.path.join(ROOT, "results", "raw", "task_c2a_rsa_campaign.csv"), newline="") as f:
        rsa_rows = list(csv.DictReader(f))
    rsa = {
        "n": len(rsa_rows),
        "crashed": sum(1 for r in rsa_rows if r["attack_result"] == "crashed"),
        "no_sig_other": 0,
        "no_effect": sum(1 for r in rsa_rows if r["attack_result"] == "not_faulty"),
        "invalid": sum(1 for r in rsa_rows if r["attack_result"] in ("full", "none")),
    }

    qemu = _qemu_outcome_counts()
    order = ["rsa_crt", "ecdsa_det", "ecdsa_hedged", "ed25519_det", "mldsa_det", "mldsa_hedged"]
    display = {
        "rsa_crt": "RSA-CRT", "ecdsa_det": "ECDSA\n(det.)", "ecdsa_hedged": "ECDSA\n(hedged)",
        "ed25519_det": "Ed25519\n(det.)", "mldsa_det": "ML-DSA-44\n(det.)",
        "mldsa_hedged": "ML-DSA-44\n(hedged)",
    }
    data = {"rsa_crt": rsa}
    data.update(qemu)

    cats = ["crashed", "no_sig_other", "no_effect", "invalid"]
    cat_labels = {"crashed": "Crashed", "no_sig_other": "No signature released (no crash)",
                  "no_effect": "No effect / correct signature", "invalid": "Invalid signature released"}
    cat_colors = {"crashed": "#636363", "no_sig_other": "#bdbdbd",
                  "no_effect": "#31a354", "invalid": "#de2d26"}

    src_path = os.path.join(FIG_DIR, "fig5_fault_outcomes_source.csv")
    with open(src_path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["target", "n_fault_trials"] + cats + [f"frac_{c}" for c in cats])
        for t in order:
            d = data[t]
            w.writerow([t, d["n"]] + [d[c] for c in cats] + [d[c] / d["n"] for c in cats])

    fig, ax = plt.subplots(figsize=(8, 4.8))
    x = range(len(order))
    bottoms = [0.0] * len(order)
    for c in cats:
        heights = [data[t][c] / data[t]["n"] for t in order]
        ax.bar(x, heights, bottom=bottoms, color=cat_colors[c], label=cat_labels[c])
        for i, h in enumerate(heights):
            if h > 0.03:
                ax.text(i, bottoms[i] + h / 2, f"{data[order[i]][c]}", ha="center", va="center", fontsize=8)
        bottoms = [b + h for b, h in zip(bottoms, heights)]
    ax.set_xticks(list(x))
    ax.set_xticklabels([display[t] for t in order], fontsize=8)
    ax.set_ylabel("Fraction of fault trials")
    ax.set_ylim(0, 1.0)
    ax.set_title("Fault-outcome breakdown per algorithm/mode\n"
                  "(Task C/C2/C2a real campaigns; counts labeled)")
    ax.legend(fontsize=7, loc="upper center", bbox_to_anchor=(0.5, -0.18), ncol=2)
    plt.tight_layout()
    out_path = os.path.join(FIG_DIR, "fig5_fault_outcomes.png")
    plt.savefig(out_path, dpi=150, bbox_inches="tight")
    plt.close()
    print(f"-> {out_path}\n-> {src_path}")


# ---------------------------------------------------------------------------
# Figure 6: RSA-CRT exploitability by fault location
# ---------------------------------------------------------------------------
def figure6_rsa_exploit_by_location():
    path = os.path.join(ROOT, "results", "raw", "task_c2a_rsa_campaign.csv")
    with open(path, newline="") as f:
        rows = list(csv.DictReader(f))

    # The CSV's fault_kind column (register vs memory/stack) is the split
    # this data actually supports cleanly: every exploitable ("full")
    # outcome in this campaign came from a register fault (386/386); zero
    # came from a memory/stack fault, despite 1,000 memory-fault trials
    # being run. We report this split, not landed_in (CRT branch-call vs
    # combine-call instruction), since fault_kind is the column whose
    # categories are balanced by design (1,000 trials each) and whose
    # result is the more informative one.
    cats = ["register", "memory"]
    counts = {c: {"n": 0, "full": 0} for c in cats}
    for r in rows:
        c = r["fault_kind"]
        if c not in counts:
            continue
        counts[c]["n"] += 1
        if r["attack_result"] == "full":
            counts[c]["full"] += 1

    src_path = os.path.join(FIG_DIR, "fig6_rsa_exploit_by_location_source.csv")
    with open(src_path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["fault_kind_column_value", "n_trials", "n_exploitable",
                    "p_exploitable", "ci95_low", "ci95_high"])
        for c in cats:
            n, s = counts[c]["n"], counts[c]["full"]
            lo, hi = wilson_ci(s, n)
            w.writerow([c, n, s, s / n if n else "", lo, hi])

    fig, ax = plt.subplots(figsize=(5, 4.2))
    p_vals = [counts[c]["full"] / counts[c]["n"] for c in cats]
    cis = [wilson_ci(counts[c]["full"], counts[c]["n"]) for c in cats]
    err_lo = [max(0, p - lo) for p, (lo, hi) in zip(p_vals, cis)]
    err_hi = [max(0, hi - p) for p, (lo, hi) in zip(p_vals, cis)]
    bars = ax.bar(["Register fault", "Memory/stack fault"], p_vals, color=["#de2d26", "#3182bd"])
    ax.errorbar(range(len(cats)), p_vals, yerr=[err_lo, err_hi], fmt="none", ecolor="black", capsize=4)
    for i, c in enumerate(cats):
        ax.text(i, p_vals[i] + err_hi[i] + 0.02,
                 f"{counts[c]['full']}/{counts[c]['n']}", ha="center", fontsize=9)
    ax.set_ylabel("P(exploitable | fault), RSA-CRT")
    ax.set_ylim(0, max(p_vals) * 1.4 + 0.05)
    ax.set_title("RSA-CRT exploitability by where the fault landed\n"
                  "(fault_kind column, task_c2a_rsa_campaign.csv)")
    plt.tight_layout()
    out_path = os.path.join(FIG_DIR, "fig6_rsa_exploit_by_location.png")
    plt.savefig(out_path, dpi=150)
    plt.close()
    print(f"-> {out_path}\n-> {src_path}")


# ---------------------------------------------------------------------------
# Figure 7: ECDSA nonce-bias threshold curve (Task C2c HNP lattice sweep)
# ---------------------------------------------------------------------------
def figure7_ecdsa_bias_threshold():
    path = os.path.join(ROOT, "results", "raw", "task_c2c_ecdsa_lattice_sweep.csv")
    if not os.path.exists(path):
        print(f"SKIPPING Figure 7 (ECDSA nonce-bias threshold curve): "
              f"{path} not found.")
        return

    rows = list(csv.DictReader(open(path, newline="")))
    required = {"bias_bits", "m_signatures", "seed", "recovered"}
    if not required.issubset(rows[0].keys()):
        print(f"SKIPPING Figure 7: {path} is missing one of {required} "
              f"(has {set(rows[0].keys())}).")
        return

    grid = {}
    for r in rows:
        b, m = int(r["bias_bits"]), int(r["m_signatures"])
        grid.setdefault(b, {}).setdefault(m, []).append(r["recovered"] == "True")

    # Threshold K for each bias level: the smallest swept m_signatures at
    # which ALL seeds at that point recovered the key. If no swept m
    # recovers at every seed, that bias level is reported as "not reached"
    # rather than guessed.
    threshold = {}
    for b in sorted(grid):
        ms = sorted(grid[b])
        threshold[b] = next((m for m in ms if all(grid[b][m])), None)

    src_path = os.path.join(FIG_DIR, "fig7_ecdsa_bias_threshold_source.csv")
    with open(src_path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["bias_bits", "threshold_m_signatures", "n_seeds_per_point",
                     "m_signatures_values_swept"])
        for b in sorted(grid):
            n_seeds = len(next(iter(grid[b].values())))
            w.writerow([b, threshold[b] if threshold[b] is not None else "NOT_REACHED",
                        n_seeds, ";".join(str(m) for m in sorted(grid[b]))])

    bs = [b for b in sorted(grid) if threshold[b] is not None]
    ks = [threshold[b] for b in bs]

    fig, ax = plt.subplots(figsize=(6, 4.2))
    ax.plot(bs, ks, marker="o", color="#2c7fb8")
    for b, k in zip(bs, ks):
        ax.annotate(str(k), (b, k), textcoords="offset points", xytext=(0, 6), ha="center", fontsize=8)
    ax.set_xlabel("Nonce bias magnitude (bits forced to zero)")
    ax.set_ylabel("Signatures $K$ needed for 100% lattice recovery\n(min. swept $m$ where all 3 seeds succeed)")
    ax.set_title("ECDSA HNP lattice-attack threshold\n"
                  "(targeted-fault scenario, Task C2c sweep; 3 seeds/point)")
    ax.grid(True, alpha=0.3)
    plt.tight_layout()
    out_path = os.path.join(FIG_DIR, "fig7_ecdsa_bias_threshold.png")
    plt.savefig(out_path, dpi=150)
    plt.close()
    print(f"-> {out_path}\n-> {src_path}")


# ---------------------------------------------------------------------------
# Table: per-algorithm/mode exploitability summary (LaTeX, code-generated)
# ---------------------------------------------------------------------------
def table_permode_summary():
    # RSA-CRT (no mode distinction).
    with open(os.path.join(ROOT, "results", "raw", "task_c2a_rsa_campaign.csv"), newline="") as f:
        rsa_rows = list(csv.DictReader(f))
    rsa_n = len(rsa_rows)
    rsa_invalid = sum(1 for r in rsa_rows if r["attack_result"] in ("full", "none"))
    rsa_full = sum(1 for r in rsa_rows if r["attack_result"] == "full")

    # ECDSA/Ed25519/ML-DSA per-mode fault-trial and invalid-signature
    # counts, from the combined Task C + Task C2 QEMU campaigns.
    qemu = {}
    for fname in ("task_c_campaign.csv", "task_c2_qemu_campaign.csv"):
        path = os.path.join(ROOT, "results", "raw", fname)
        with open(path, newline="") as f:
            csv.field_size_limit(10 ** 9)
            for r in csv.DictReader(f):
                t = r["target"]
                qemu.setdefault(t, {"n": 0, "n_invalid": 0})
                qemu[t]["n"] += 1
                crashed = r["crashed"] == "True"
                released = r["sig_released"] == "True"
                valid = r["verify_ok"] == "True"
                if (not crashed) and released and (not valid):
                    qemu[t]["n_invalid"] += 1

    # Per-mode exploited count, from the combined Task D + Task D2 attack
    # logs (the follow-up analysis run on each released-invalid signature).
    exploit = {}
    for fname in ("task_d_attack_log.csv", "task_d2_attack_log.csv"):
        path = os.path.join(ROOT, "results", "raw", fname)
        if not os.path.exists(path):
            continue
        with open(path, newline="") as f:
            for r in csv.DictReader(f):
                t = r["target"]
                exploit.setdefault(t, {"n": 0, "full": 0})
                exploit[t]["n"] += 1
                if r["key_recovered"] == "full":
                    exploit[t]["full"] += 1

    # mldsa_det / mldsa_hedged exploit stage is NOT MEASURABLE (packed
    # FIPS 204 decoding not implemented), even though n_invalid above IS
    # measurable for them -- matching results/risk_primary.csv's existing
    # mldsa row and docs/notes/phase2_taskD_summary.md.
    NOT_MEASURABLE_MODES = {"mldsa_det", "mldsa_hedged"}

    rows_spec = [
        ("RSA-CRT", None),
        ("ECDSA (deterministic)", "ecdsa_det"),
        ("ECDSA (hedged)", "ecdsa_hedged"),
        ("Ed25519 (deterministic)", "ed25519_det"),
        ("ML-DSA-44 (deterministic)", "mldsa_det"),
        ("ML-DSA-44 (hedged)", "mldsa_hedged"),
    ]

    table_rows = []
    for label, key in rows_spec:
        if key is None:
            n = rsa_n
            n_invalid = rsa_invalid
            s = rsa_full
            p_invalid = n_invalid / n
            p_exploit_given_invalid = s / n_invalid
            p_exploit_given_fault = s / n
            ci_lo, ci_hi = wilson_ci(s, n)
            one_sided = None
            status = "measured"
        elif key in NOT_MEASURABLE_MODES:
            n = qemu[key]["n"]
            n_invalid = qemu[key]["n_invalid"]
            p_invalid = n_invalid / n
            p_exploit_given_invalid = None
            p_exploit_given_fault = None
            ci_lo = ci_hi = one_sided = None
            status = "NOT MEASURABLE"
        else:
            n = qemu[key]["n"]
            n_invalid = qemu[key]["n_invalid"]
            s = exploit.get(key, {"full": 0})["full"]
            p_invalid = n_invalid / n
            p_exploit_given_invalid = (s / n_invalid) if n_invalid else float("nan")
            p_exploit_given_fault = s / n
            ci_lo, ci_hi = wilson_ci(s, n)
            one_sided = wilson_one_sided_upper(s, n) if s == 0 else None
            status = "measured"
        table_rows.append({
            "label": label, "n": n, "n_invalid": n_invalid,
            "p_invalid": p_invalid, "p_exploit_given_invalid": p_exploit_given_invalid,
            "p_exploit_given_fault": p_exploit_given_fault,
            "ci_lo": ci_lo, "ci_hi": ci_hi, "one_sided": one_sided, "status": status,
        })

    src_path = os.path.join(FIG_DIR, "table_permode_summary_source.csv")
    with open(src_path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["label", "n_fault_trials", "n_invalid", "p_invalid_given_fault",
                    "p_exploit_given_invalid", "p_exploit_given_fault",
                    "ci95_low_unconditional", "ci95_high_unconditional",
                    "one_sided_upper95_unconditional", "status"])
        for r in table_rows:
            w.writerow([r["label"], r["n"], r["n_invalid"], r["p_invalid"],
                        r["p_exploit_given_invalid"] if r["p_exploit_given_invalid"] is not None else "NOT_MEASURABLE",
                        r["p_exploit_given_fault"] if r["p_exploit_given_fault"] is not None else "NOT_MEASURABLE",
                        r["ci_lo"] if r["ci_lo"] is not None else "",
                        r["ci_hi"] if r["ci_hi"] is not None else "",
                        r["one_sided"] if r["one_sided"] is not None else "",
                        r["status"]])

    # Build the LaTeX table fragment, every number interpolated from
    # table_rows (never hand-typed).
    lines = []
    lines.append(r"\begin{table*}[t]")
    lines.append(r"\centering")
    lines.append(r"\caption{Per-algorithm/mode exploitability summary, generated by "
                 r"\texttt{paper/figures/make\_figures.py} from the committed campaign CSVs "
                 r"(\texttt{paper/figures/table\_permode\_summary\_source.csv}).}")
    lines.append(r"\label{tab:permode}")
    lines.append(r"\begin{tabular}{lccccl}")
    lines.append(r"\toprule")
    lines.append(r"Algorithm/mode & $n_{\text{trials}}$ & $P(\text{inv}|\text{fault})$ & "
                 r"$P(\text{exp}|\text{inv})$ & $P(\text{exp}|\text{fault})$ & Status \\")
    lines.append(r"\midrule")
    for r in table_rows:
        p_inv_s = f"{r['p_invalid'] * 100:.1f}\\%"
        if r["status"] == "NOT MEASURABLE":
            pei_s, pef_s = "N/M", "N/M"
            status_s = r"\textbf{NOT MEAS.}"
        else:
            pei_s = f"{r['p_exploit_given_invalid'] * 100:.1f}\\%"
            if r["one_sided"] is not None:
                pef_s = f"0.0\\%$^\\dagger$"
            else:
                pef_s = f"{r['p_exploit_given_fault'] * 100:.1f}\\%"
            status_s = "measured"
        lines.append(f"{r['label']} & {r['n']} & {p_inv_s} & {pei_s} & {pef_s} & {status_s} \\\\")
        if r["status"] == "measured" and r["one_sided"] is not None:
            lines.append(r"\multicolumn{6}{l}{\scriptsize\hspace{1em}$^\dagger$"
                         f"0/{r['n']} observed; one-sided 95\\% upper bound "
                         f"{r['one_sided'] * 100:.1f}\\%" + r"}\\")
        elif r["status"] == "measured":
            lo, hi = r["ci_lo"], r["ci_hi"]
            lines.append(r"\multicolumn{6}{l}{\scriptsize\hspace{1em}"
                         f"95\\% CI [{lo * 100:.1f}\\%, {hi * 100:.1f}\\%] "
                         f"({r['n_invalid']} invalid, {r['n']} fault trials)" + r"}\\")
    lines.append(r"\bottomrule")
    lines.append(r"\end{tabular}")
    lines.append(r"\end{table*}")

    out_path = os.path.join(FIG_DIR, "table_permode_summary.tex")
    with open(out_path, "w") as f:
        f.write("\n".join(lines) + "\n")
    print(f"-> {out_path}\n-> {src_path}")


if __name__ == "__main__":
    figure1_risk_table()
    figure2_exploitable_fraction()
    figure3_countermeasure_comparison()
    figure4_risk_sensitivity()
    figure5_fault_outcome_breakdown()
    figure6_rsa_exploit_by_location()
    figure7_ecdsa_bias_threshold()
    table_permode_summary()

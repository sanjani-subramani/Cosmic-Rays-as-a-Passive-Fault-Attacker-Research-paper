#!/usr/bin/env python3
"""
Phase 2 Task G2: risk framing + sensitivity (RQ2).

Three things, per the task's instruction:

1. PRIMARY quantity (assumption-light): the per-signature exploitable
   probability per algorithm, P(exploitable | released invalid) x
   P(released invalid | fault) -- i.e. "if a single-bit fault happens
   during one signing operation, what is the probability it leaks the
   key." This needs NO SEU-rate, workload, b_bits or t_sign assumption --
   it is exactly what Task C2/D2's real campaigns measured. Reported
   here as the headline number, not buried under the full risk-model
   grid.

2. lambda/year and 3yr/5yr mission exposure, reported ONLY as a banded
   low/typical/high range per orbit x algorithm (collapsing
   results/risk_model.csv's full seu_scenario x n_sign_scenario grid),
   clearly labeled assumption-dependent (workload + b_bits + t_sign +,
   for GEO/LUNAR, a modeled not measured SEU rate).

3. A sensitivity sweep of lambda and 5yr exposure over N_sign and b_bits
   individually (other inputs held at their typical/measured values),
   per algorithm -- results/sensitivity.csv.

Also prints the one-line comparison of this project's modeled RSA-CRT
per-signature exploit rate against the real-world Earth rate measured by
Ryan, He, Sullivan, Heninger, "Passive SSH Key Compromise via Lattices",
CCS 2023 (eprint 2023/1711): of 1,248,108,063 real RSA SSH signatures
observed in their internet-wide scan, 4,962 were exploitable via their
lattice attack (593,671 "failed to validate"; 4,962 of those yielded a
key, 189 unique RSA key pairs) -- an exact per-signature rate of
4962/1248108063 = 3.976e-6, confirmed directly from the paper's own
Section 4.2.1 (not the commonly paraphrased "~1 in a million").

Run from the repo root: python analysis/risk_framing.py
Outputs: results/risk_primary.csv, results/risk_banded.csv,
results/sensitivity.csv
"""
import csv
import math
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "analysis"))
import risk_model as RM  # noqa: E402

# Ryan et al. CCS 2023 -- exact figures from the paper's own Section 4.2.1.
RYAN_TOTAL_RSA_SIGS = 1_248_108_063
RYAN_INVALID_SIGS = 593_671
RYAN_RECOVERED_SIGS = 4_962
RYAN_RECOVERED_KEYS = 189
RYAN_PER_SIG_RATE = RYAN_RECOVERED_SIGS / RYAN_TOTAL_RSA_SIGS


def wilson_ci(successes, n, z=1.96):
    if n == 0:
        return (float("nan"), float("nan"))
    p = successes / n
    denom = 1 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    half = (z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))) / denom
    return (max(0.0, center - half), min(1.0, center + half))


def wilson_one_sided_upper(successes, n, z=1.645):
    """One-sided 95% upper confidence bound (Wilson score, z=1.645)."""
    if n == 0:
        return float("nan")
    p = successes / n
    denom = 1 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    half = (z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))) / denom
    return min(1.0, center + half)


def primary_quantity():
    """Per-signature (per-fault) exploitable probability, assumption-light:
    needs only the two measured campaign conditional probabilities.

    Reviewer fix (2026-12-24): the headline P(exploit|fault) CI is now the
    UNCONDITIONAL Wilson interval on the exploitable count taken directly
    over the full fault-trial space (successes = pex['s'], n = pin['n'],
    i.e. the total number of real fault trials run for that algorithm,
    not just the smaller number of trials that happened to come back
    invalid). The previous approach held n_invalid fixed and only
    propagated the CI on P(exploit|invalid), which understates sampling
    uncertainty by ignoring variance in P(invalid|fault) itself; it is
    kept below as ci95_low_conditional/ci95_high_conditional for
    transparency, clearly labeled as conditional on the observed invalid
    count. A one-sided 95% upper bound (same unconditional basis) is also
    reported, since RSA-CRT, ECDSA and Ed25519 CAN hit their outcome at a
    count of 0 (no exploitable signature observed), where a one-sided
    bound is the more informative, honest statistic."""
    p_invalid = RM.p_released_invalid_given_fault()
    p_exploit = RM.p_exploitable_given_released_invalid()
    rows = []
    for algo in RM.ALGORITHMS:
        pin, pex = p_invalid[algo], p_exploit[algo]
        if pex["p"] is None:
            rows.append({
                "algorithm": algo,
                "p_released_invalid_given_fault": pin["p"],
                "n_fault_trials": pin["n"],
                "p_exploitable_given_released_invalid": "NOT_MEASURABLE",
                "p_exploitable_given_fault": "NOT_MEASURABLE",
                "ci95_low_unconditional": "", "ci95_high_unconditional": "",
                "one_sided_upper95_unconditional": "",
                "ci95_low_conditional": "", "ci95_high_conditional": "",
                "notes": pex["source"],
            })
            continue
        per_fault = pin["p"] * pex["p"]
        # UNCONDITIONAL: treat the whole fault-trial count as one binomial
        # directly on the exploitable outcome (the honest, reviewer-
        # requested fix).
        ci_unc = wilson_ci(pex["s"], pin["n"])
        one_sided_unc = wilson_one_sided_upper(pex["s"], pin["n"])
        # CONDITIONAL (previous approach, kept for transparency): CI on
        # P(exploit|invalid) rescaled by the point estimate of
        # P(invalid|fault), i.e. holds n_invalid fixed at its observed
        # value.
        ci_cond = wilson_ci(pex["s"], pex["n"])
        rows.append({
            "algorithm": algo,
            "p_released_invalid_given_fault": pin["p"],
            "n_fault_trials": pin["n"],
            "p_exploitable_given_released_invalid": pex["p"],
            "p_exploitable_given_fault": per_fault,
            "ci95_low_unconditional": ci_unc[0],
            "ci95_high_unconditional": ci_unc[1],
            "one_sided_upper95_unconditional": one_sided_unc,
            "ci95_low_conditional": pin["p"] * ci_cond[0],
            "ci95_high_conditional": pin["p"] * ci_cond[1],
            "notes": f"measured {pex['s']}/{pex['n']} exploitable among released-invalid signatures "
                     f"({pex['s']}/{pin['n']} exploitable among all real fault trials); "
                     f"{pex['source']}",
        })
    out_path = os.path.join(ROOT, "results", "risk_primary.csv")
    with open(out_path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    print(f"-> {out_path}")
    return rows


def banded_summary():
    """Collapse risk_model.csv's full grid into one low/typ/high band per
    orbit x algorithm: low = (seu low, N low), typ = (seu typ, N typ),
    high = (seu high, N high)."""
    rm_path = os.path.join(ROOT, "results", "risk_model.csv")
    with open(rm_path, newline="") as f:
        all_rows = list(csv.DictReader(f))

    out_rows = []
    for orbit in RM.ORBITS:
        for algo in RM.ALGORITHMS:
            subset = {r["seu_scenario"] + "_" + r["n_sign_scenario"]: r
                      for r in all_rows
                      if r["orbit"] == orbit and r["algorithm"] == algo and r["model_type"] == "poisson_lambda"}
            row = {"orbit": orbit, "algorithm": algo, "rate_type": RM.ORBITS[orbit]["rate_type"]}
            for band, key in (("low", "low_low"), ("typ", "typ_typ"), ("high", "high_high")):
                r = subset.get(key)
                if r is None:
                    row[f"lambda_{band}"] = "NOT_MEASURABLE"
                    row[f"p_leak_3yr_{band}"] = "NOT_MEASURABLE"
                    row[f"p_leak_5yr_{band}"] = "NOT_MEASURABLE"
                    continue
                lam = r["lambda_per_year"]
                row[f"lambda_{band}"] = lam if lam == "NOT_MEASURABLE" else float(lam)
                row[f"p_leak_3yr_{band}"] = r["p_leak_3yr"] if r["p_leak_3yr"] == "NOT_MEASURABLE" else float(r["p_leak_3yr"])
                row[f"p_leak_5yr_{band}"] = r["p_leak_5yr"] if r["p_leak_5yr"] == "NOT_MEASURABLE" else float(r["p_leak_5yr"])
            row["assumption_dependent"] = "YES -- band driven by N_sign/year ASSUMPTION (workload.csv S1/S2/S3) " \
                                           "and, for GEO/LUNAR, a MODELED (not measured) SEU rate; see " \
                                           "docs/notes/phase2_final_summary.md"
            out_rows.append(row)

    out_path = os.path.join(ROOT, "results", "risk_banded.csv")
    fieldnames = ["orbit", "algorithm", "rate_type", "lambda_low", "lambda_typ", "lambda_high",
                  "p_leak_3yr_low", "p_leak_3yr_typ", "p_leak_3yr_high",
                  "p_leak_5yr_low", "p_leak_5yr_typ", "p_leak_5yr_high", "assumption_dependent"]
    with open(out_path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(out_rows)
    print(f"-> {out_path}")
    return out_rows


def sensitivity_sweep():
    """How lambda and 5yr exposure vary as N_sign and b_bits each range
    over plausible values, other inputs held at typical/measured values,
    at each orbit's typical SEU-rate scenario."""
    p_invalid = RM.p_released_invalid_given_fault()
    p_exploit = RM.p_exploitable_given_released_invalid()

    n_sign_sweep = [1e2, 1e3, 1e4, 1e5, 1e6, 1e7, 1e8]
    b_bits_multipliers = [0.25, 0.5, 1.0, 2.0, 4.0]

    out_rows = []
    for orbit, orbit_info in RM.ORBITS.items():
        r_typ = orbit_info["rates"]["typ"]
        for algo in RM.ALGORITHMS:
            pin = p_invalid[algo]
            pex = p_exploit[algo]
            if pex["p"] is None:
                continue
            t_sign = RM.T_SIGN_S[algo]
            b_bits_base = RM.B_BITS[algo]

            # Sweep N_sign, holding b_bits at its stated baseline.
            for n_sign in n_sign_sweep:
                p_fault = r_typ * (t_sign / 86400.0) * b_bits_base
                lam = n_sign * p_fault * pin["p"] * pex["p"]
                out_rows.append({
                    "sweep_variable": "n_sign_per_year", "orbit": orbit, "algorithm": algo,
                    "n_sign_per_year": n_sign, "b_bits": b_bits_base,
                    "b_bits_multiplier": 1.0, "lambda_per_year": lam,
                    "p_leak_5yr": 1 - math.exp(-lam * 5),
                })

            # Sweep b_bits (as a multiplier on the stated baseline),
            # holding N_sign at its typical value.
            n_sign_typ = RM.N_SIGN_PER_YEAR["typ"]
            for mult in b_bits_multipliers:
                b_bits = b_bits_base * mult
                p_fault = r_typ * (t_sign / 86400.0) * b_bits
                lam = n_sign_typ * p_fault * pin["p"] * pex["p"]
                out_rows.append({
                    "sweep_variable": "b_bits_multiplier", "orbit": orbit, "algorithm": algo,
                    "n_sign_per_year": n_sign_typ, "b_bits": b_bits,
                    "b_bits_multiplier": mult, "lambda_per_year": lam,
                    "p_leak_5yr": 1 - math.exp(-lam * 5),
                })

    out_path = os.path.join(ROOT, "results", "sensitivity.csv")
    fieldnames = ["sweep_variable", "orbit", "algorithm", "n_sign_per_year", "b_bits",
                  "b_bits_multiplier", "lambda_per_year", "p_leak_5yr"]
    with open(out_path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(out_rows)
    print(f"-> {out_path} ({len(out_rows)} rows)")
    return out_rows


def ryan_comparison(primary_rows):
    rsa_row = next(r for r in primary_rows if r["algorithm"] == "rsa_crt")
    print("\nRyan et al. CCS 2023 (eprint 2023/1711), Sec 4.2.1 -- exact paper figures:")
    print(f"  {RYAN_RECOVERED_SIGS}/{RYAN_TOTAL_RSA_SIGS} real RSA SSH signatures yielded a key "
          f"= {RYAN_PER_SIG_RATE:.4e} per-signature rate ({RYAN_RECOVERED_KEYS} unique keys; "
          f"{RYAN_INVALID_SIGS} of the signatures failed to validate in the first place).")

    # Our own modeled per-signature rate (fault-conditional x natural
    # per-signature fault probability) at GEO and LEO, typical scenario.
    for orbit in ("LEO", "GEO", "LUNAR"):
        r_typ = RM.ORBITS[orbit]["rates"]["typ"]
        t_sign = RM.T_SIGN_S["rsa_crt"]
        b_bits = RM.B_BITS["rsa_crt"]
        p_fault = r_typ * (t_sign / 86400.0) * b_bits
        per_sig = p_fault * float(rsa_row["p_released_invalid_given_fault"]) * float(rsa_row["p_exploitable_given_released_invalid"])
        ratio = per_sig / RYAN_PER_SIG_RATE
        print(f"  This project's modeled RSA-CRT per-signature exploit rate in {orbit} "
              f"(typical SEU rate): {per_sig:.4e} -- {ratio:.2f}x Ryan et al.'s measured Earth rate.")


def main():
    primary_rows = primary_quantity()
    banded_summary()
    sensitivity_sweep()
    ryan_comparison(primary_rows)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
Phase 2 Task F: key-exposure risk model (RQ2).

Builds, per ORBIT x ALGORITHM, the proper risk chain (NOT just
P(exploitable|released), which Task D/D2/C2 already measured on its own):

    lambda = N_sign_per_year * P(fault during one signing)
                              * P(released invalid | fault)
                              * P(exploitable | released invalid)

    P(fault during one signing) = r * (t_sign_seconds / 86400) * b_bits

    P_mission(Y years) = 1 - exp(-lambda * Y)

All conditional probabilities (P(released invalid | fault),
P(exploitable | released invalid)) are read LIVE from this project's own
measured campaign CSVs -- nothing here is a hand-typed number for those
columns. SEU rates, workload figures, t_sign and b_bits are each cited or
explicitly marked ASSUMPTION; see docs/notes/phase2_taskEF_summary.md for
the full discussion and every NOT FOUND.

Run from the repo root:  python analysis/risk_model.py
Output: results/risk_model.csv
"""
import csv
import math
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# ---------------------------------------------------------------------------
# 1. SEU rates per orbit (data/radiation/seu_rates.csv)
# ---------------------------------------------------------------------------
# LEO: MEASURED, raw (not residual-after-ECC) SEU rates from real in-orbit
# SRAM data (Ladbury et al. 2013 NEPP report; Bentoutou et al. 2008,
# abstract only). low/typ/high = min/median/max of the 3 available raw
# measured values.
LEO_RATES = {
    "low":  1.304e-07,   # LADBURY2013_XTE_2002
    "typ":  4.657e-07,   # LADBURY2013_XTE_1996
    "high": 1.0e-06,     # BENTOUTOU2008_ALSAT1 (abstract only)
}
# GEO, LUNAR: MODELED (SPENVIS, SPENVIS2026_GEO / SPENVIS2026_LUNAR rows),
# NOT measured. Each is a single tool-output point, not a range -- no
# uncertainty quantification is fabricated around it; low=typ=high.
GEO_RATE = 4.5739e-03
LUNAR_RATE = 4.6004e-03

ORBITS = {
    "LEO":   {"rates": LEO_RATES, "rate_type": "measured"},
    "GEO":   {"rates": {"low": GEO_RATE, "typ": GEO_RATE, "high": GEO_RATE}, "rate_type": "modeled"},
    "LUNAR": {"rates": {"low": LUNAR_RATE, "typ": LUNAR_RATE, "high": LUNAR_RATE}, "rate_type": "modeled"},
}

# ---------------------------------------------------------------------------
# 2. Workload: signatures/year (data/workload/workload.csv, rows S1/S2/S3)
# ---------------------------------------------------------------------------
# ASSUMPTION, not evidence (workload.csv's own label): no published figure
# for on-board satellite signing rate was found (row W5, NOT FOUND).
N_SIGN_PER_YEAR = {"low": 1e3, "typ": 1e5, "high": 1e7}

# ---------------------------------------------------------------------------
# 3. b_bits and t_sign per algorithm -- ASSUMPTIONS and CITED figures.
# ---------------------------------------------------------------------------
# b_bits: ASSUMPTION. Defined here as the total live/sensitive state (key
# material + nonce/masking-vector + in-flight intermediates) held in
# memory/registers during one signing operation, estimated from each
# algorithm's own known data-element sizes. Not measured, not cited --
# stated plainly as an engineering approximation.
B_BITS = {
    # RSA-2048-CRT: p,q,dp,dq,qinv (~1024 bits each) + s1,s2 (~1024 bits each)
    "rsa_crt":  7 * 1024,       # = 7168
    # ECDSA P-256: private key d (256) + nonce k (256) + r,s (256+256)
    "ecdsa":    4 * 256,        # = 1024
    # Ed25519: scalar a (256) + prefix (256) + nonce r (256) + R,S (256+256)
    "ed25519":  5 * 256,        # = 1280
    # ML-DSA-44 (k=4,l=4,n=256): masking vector y (l x n x ~18-bit gamma1),
    # plus s1 (l x n x ~3-bit eta), s2 (k x n x ~3-bit eta)
    "mldsa":    4 * 256 * 18 + 4 * 256 * 3 + 4 * 256 * 3,   # = 24576
}

# t_sign (seconds): CITED cycle/time figures from real published benchmarks
# on ARM Cortex-M4-class hardware, converted to seconds where only a cycle
# count was given, using THIS PROJECT'S OWN clock assumption: 180 MHz,
# citing a real flown CubeSat OBC family (EnduroSat OBC, Cortex-M4, rated
# up to 180 MHz -- https://satsearch.co/products/endurosat-onboard-computer).
# Where a source instead gives a direct millisecond timing on ITS OWN board
# (whose clock may differ from 180 MHz), that timing is used AS-IS -- see
# docs/notes/phase2_taskEF_summary.md for the resulting cross-source clock
# inconsistency, stated plainly as a limitation, not hidden.
CLOCK_HZ_ASSUMED = 180e6

T_SIGN_S = {
    # mbed TLS benchmark-example README terminal output, FRDM-K64F board
    # (ARM Cortex-M4); RSA-2048 "private" op, assumed CRT (mbed TLS uses
    # CRT by default when p,q,dp,dq,qinv are present -- not independently
    # confirmed for this specific benchmark build). Board clock speed and
    # mbed TLS version are NOT stated on that page -- noted as a limitation.
    # https://android.googlesource.com/platform/external/mbedtls/+/11999bb72/yotta/data/example-benchmark/README.md
    "rsa_crt": 1.349,
    # Same source, same board: "ECDSA-secp256r1 : 387 ms/sign".
    "ecdsa": 0.387,
    # Owens, El Khatib, Bisheh-Niasar, Azarderakhsh, Mozaffari Kermani,
    # "Efficient and Side-Channel Resistant Ed25519 on ARM Cortex-M4",
    # SSH-SoC @ DAC 2023: Sign = 240,000 cycles (ASSEMBLY-OPTIMIZED; this
    # project's actual target uses libsodium's unoptimized ref10 reference
    # C, which would be SLOWER -- no ref10-specific Cortex-M4 figure was
    # found; this is reported as a lower-bound estimate, not a measurement
    # of the project's own code). No clock given on the source page; this
    # project's 180 MHz assumption is applied to convert cycles -> seconds.
    "ed25519": 240_000 / CLOCK_HZ_ASSUMED,
    # wolfSSL, "Updated Post-Quantum Benchmarks for ML-KEM and ML-DSA on
    # STM32" (2025), NUCLEO-F439ZI board (ARM Cortex-M4 @ 168 MHz): "ML-DSA
    # 44 sign ... avg 60.333 ms"; page states ML-DSA specifically is NOT
    # using assembly optimizations ("just well constructed C code"),
    # reasonably comparable to this project's PQClean clean-C reference.
    "mldsa": 0.060333,
}

ALGORITHMS = ["rsa_crt", "ecdsa", "ed25519", "mldsa"]

# ---------------------------------------------------------------------------
# 4. Measured conditional probabilities, read LIVE from this project's own
#    campaign CSVs (nothing here is hand-typed).
# ---------------------------------------------------------------------------


def wilson_ci(successes, n, z=1.96):
    if n == 0:
        return (float("nan"), float("nan"))
    p = successes / n
    denom = 1 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    half = (z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))) / denom
    return (max(0.0, center - half), min(1.0, center + half))


def p_released_invalid_given_fault():
    """P(released invalid | fault) per algorithm, from the Task C + Task C2
    real campaign breakdowns (every trial in these CSVs had a fault
    actually injected, by construction)."""
    out = {}

    # RSA-CRT: harness/campaign_c2a_rsa.py's 2000-trial Unicorn campaign.
    with open(os.path.join(ROOT, "results", "raw", "task_c2a_rsa_campaign.csv"), newline="") as f:
        rows = list(csv.DictReader(f))
    n = len(rows)
    n_invalid = sum(1 for r in rows if r["attack_result"] in ("full", "none"))
    out["rsa_crt"] = {"n": n, "n_invalid": n_invalid, "p": n_invalid / n}

    # ECDSA/Ed25519/ML-DSA: combine Task C (task_c_campaign.csv) + Task C2
    # (task_c2_qemu_campaign.csv) QEMU-ARM real campaigns.
    combined = {}
    for fname in ("task_c_campaign.csv", "task_c2_qemu_campaign.csv"):
        with open(os.path.join(ROOT, "results", "raw", fname), newline="") as f:
            csv.field_size_limit(10 ** 9)
            for row in csv.DictReader(f):
                t = row["target"]
                combined.setdefault(t, {"n": 0, "n_invalid": 0})
                combined[t]["n"] += 1
                released = row["sig_released"] == "True"
                valid = row["verify_ok"] == "True"
                crashed = row["crashed"] == "True"
                if (not crashed) and released and (not valid):
                    combined[t]["n_invalid"] += 1

    def merge_modes(prefix):
        n = sum(combined[k]["n"] for k in combined if k.startswith(prefix))
        ni = sum(combined[k]["n_invalid"] for k in combined if k.startswith(prefix))
        return {"n": n, "n_invalid": ni, "p": ni / n if n else float("nan")}

    out["ecdsa"] = merge_modes("ecdsa_")      # det + hedged combined
    out["ed25519"] = merge_modes("ed25519_")
    out["mldsa"] = merge_modes("mldsa_")
    return out


def p_exploitable_given_released_invalid():
    """P(exploitable | released invalid), from the Task D/D2 real-campaign
    attack logs where measurable, else NOT MEASURABLE (never fabricated)."""
    out = {}

    # RSA-CRT: from the SAME campaign CSV (Bellcore attack already run
    # inline per trial in campaign_c2a_rsa.py).
    with open(os.path.join(ROOT, "results", "raw", "task_c2a_rsa_campaign.csv"), newline="") as f:
        rows = list(csv.DictReader(f))
    invalid = [r for r in rows if r["attack_result"] in ("full", "none")]
    full = [r for r in invalid if r["attack_result"] == "full"]
    n, s = len(invalid), len(full)
    out["rsa_crt"] = {"n": n, "s": s, "p": s / n if n else float("nan"), "ci": wilson_ci(s, n),
                       "source": "measured_random_campaign"}

    # ECDSA, Ed25519, ML-DSA: from the combined Task D3 + Task D3(C2) attack
    # logs. Only Ed25519-det and ECDSA-det have a defined "exploitable"
    # outcome measured against the real campaign (ECDSA-hedged, ML-DSA both
    # modes remain not_applicable/not measurable per Task D1/D3's own
    # documented limitations).
    combined_outcomes = {}
    for fname in ("task_d_attack_log.csv", "task_d2_attack_log.csv"):
        path = os.path.join(ROOT, "results", "raw", fname)
        if not os.path.exists(path):
            continue
        with open(path, newline="") as f:
            for row in csv.DictReader(f):
                t = row["target"]
                combined_outcomes.setdefault(t, {"n": 0, "full": 0})
                combined_outcomes[t]["n"] += 1
                if row["key_recovered"] == "full":
                    combined_outcomes[t]["full"] += 1

    def merge(keys):
        n = sum(combined_outcomes.get(k, {"n": 0})["n"] for k in keys)
        s = sum(combined_outcomes.get(k, {"full": 0})["full"] for k in keys)
        return n, s

    n, s = merge(["ed25519_det"])
    out["ed25519"] = {"n": n, "s": s, "p": s / n if n else float("nan"), "ci": wilson_ci(s, n),
                       "source": "measured_random_campaign"}

    n, s = merge(["ecdsa_det", "ecdsa_hedged"])
    out["ecdsa"] = {"n": n, "s": s, "p": s / n if n else float("nan"), "ci": wilson_ci(s, n),
                     "source": "measured_random_campaign (note: this measures the SAME-r/direct-recovery "
                               "precondition only; see the separate K-biased TARGETED-fault model below "
                               "for ECDSA's lattice attack, which this random-fault number does not cover)"}

    out["mldsa"] = {"n": None, "s": None, "p": None, "ci": (None, None),
                     "source": "NOT MEASURABLE: requires decoding z and the challenge seed out of the "
                               "packed FIPS 204 signature (not implemented); see docs/notes/phase2_taskD_summary.md"}
    return out


def ecdsa_k_biased_table():
    """ECDSA's HNP lattice attack needs K biased signatures, not one fault.
    Reads the real sweep from Task C2c and reports, per bias level, the
    expected TIME to accumulate K signatures at each signing-rate scenario
    -- this is the TARGETED-fault scenario (an adversary who can reliably
    induce the bias on demand), bounded only by how often the satellite
    signs at all, NOT a natural-SEU-rate estimate (this project's random
    fault campaigns found 0 naturally nonce-biased signatures; there is no
    measured natural rate for "a fault that biases the nonce by B bits" to
    plug into a Poisson lambda, so this model is reported on its own terms,
    not forced into the lambda formula above)."""
    path = os.path.join(ROOT, "results", "raw", "task_c2c_ecdsa_lattice_sweep.csv")
    rows = list(csv.DictReader(open(path, newline="")))
    bias_levels = sorted(set(int(r["bias_bits"]) for r in rows))
    m_levels = sorted(set(int(r["m_signatures"]) for r in rows))

    thresholds = {}
    for bias in bias_levels:
        for m in m_levels:
            subset = [r for r in rows if int(r["bias_bits"]) == bias and int(r["m_signatures"]) == m]
            if subset and all(r["recovered"] == "True" for r in subset):
                thresholds[bias] = m
                break
        else:
            thresholds[bias] = None
    return thresholds


def main():
    p_invalid = p_released_invalid_given_fault()
    p_exploit = p_exploitable_given_released_invalid()
    k_table = ecdsa_k_biased_table()

    out_rows = []

    # --- Poisson-lambda model: RSA-CRT, Ed25519 (measured random-fault
    # exploit rate), and ECDSA under the SAME random-fault measurement
    # (which only covers its direct/same-r precondition, not the lattice
    # attack -- see note in p_exploit). ML-DSA: not computable (NOT
    # MEASURABLE P(exploitable|...)), reported as such.
    for orbit, orbit_info in ORBITS.items():
        for algo in ALGORITHMS:
            pin = p_invalid[algo]
            pex = p_exploit[algo]
            for scenario in ("low", "typ", "high"):
                r = orbit_info["rates"][scenario]
                b_bits = B_BITS[algo]
                t_sign = T_SIGN_S[algo]
                p_fault = r * (t_sign / 86400.0) * b_bits

                row = {
                    "orbit": orbit, "algorithm": algo, "model_type": "poisson_lambda",
                    "rate_type": orbit_info["rate_type"], "seu_scenario": scenario,
                    "seu_rate_upsets_per_bit_per_day": r,
                    "b_bits": b_bits, "t_sign_s": round(t_sign, 6),
                    "p_fault_per_signing": p_fault,
                    "p_released_invalid_given_fault": pin["p"],
                    "n_campaign_trials_for_p_invalid": pin["n"],
                }

                if pex["p"] is None:
                    row.update({
                        "p_exploitable_given_released_invalid": "NOT_MEASURABLE",
                        "lambda_per_year": "NOT_MEASURABLE",
                        "years_to_first_leak": "NOT_MEASURABLE",
                        "p_leak_3yr": "NOT_MEASURABLE", "p_leak_5yr": "NOT_MEASURABLE",
                        "notes": pex["source"],
                    })
                    for n_scenario in ("low", "typ", "high"):
                        r2 = dict(row)
                        r2["n_sign_scenario"] = n_scenario
                        r2["n_sign_per_year"] = N_SIGN_PER_YEAR[n_scenario]
                        out_rows.append(r2)
                    continue

                for n_scenario in ("low", "typ", "high"):
                    n_sign = N_SIGN_PER_YEAR[n_scenario]
                    lam = n_sign * p_fault * pin["p"] * pex["p"]
                    r2 = dict(row)
                    r2["n_sign_scenario"] = n_scenario
                    r2["n_sign_per_year"] = n_sign
                    r2["p_exploitable_given_released_invalid"] = pex["p"]
                    r2["lambda_per_year"] = lam
                    r2["years_to_first_leak"] = (1.0 / lam) if lam > 0 else float("inf")
                    r2["p_leak_3yr"] = 1 - math.exp(-lam * 3)
                    r2["p_leak_5yr"] = 1 - math.exp(-lam * 5)
                    r2["notes"] = (f"{pex['source']}; measured p_exploit={pex['s']}/{pex['n']}, "
                                   f"95% CI [{pex['ci'][0]:.4f},{pex['ci'][1]:.4f}]" if pex["n"] else pex["source"])
                    out_rows.append(r2)

    # --- ECDSA K-biased TARGETED-fault model: orbit-independent (depends
    # only on signing rate, not SEU rate), reported as its own model_type.
    for bias, k in k_table.items():
        if k is None:
            continue
        for n_scenario in ("low", "typ", "high"):
            n_sign = N_SIGN_PER_YEAR[n_scenario]
            years_to_k = k / n_sign
            out_rows.append({
                "orbit": "n/a (targeted fault, not SEU-rate-dependent)", "algorithm": "ecdsa",
                "model_type": "k_biased_targeted", "rate_type": "n/a",
                "seu_scenario": "n/a", "seu_rate_upsets_per_bit_per_day": "",
                "b_bits": "", "t_sign_s": "", "p_fault_per_signing": "",
                "p_released_invalid_given_fault": "", "n_campaign_trials_for_p_invalid": "",
                "n_sign_scenario": n_scenario, "n_sign_per_year": n_sign,
                "p_exploitable_given_released_invalid": "", "lambda_per_year": "",
                "years_to_first_leak": years_to_k,
                "p_leak_3yr": "YES" if years_to_k <= 3 else "NO",
                "p_leak_5yr": "YES" if years_to_k <= 5 else "NO",
                "notes": (f"bias_bits={bias}, K={k} signatures with that bias needed for 100% lattice "
                          f"recovery (results/raw/task_c2c_ecdsa_lattice_sweep.csv); assumes an attacker "
                          f"can reliably induce this bias on every signing event -- a TARGETED-fault "
                          f"scenario, not a measured natural SEU rate"),
            })

    out_path = os.path.join(ROOT, "results", "risk_model.csv")
    fieldnames = ["orbit", "algorithm", "model_type", "rate_type", "seu_scenario",
                  "seu_rate_upsets_per_bit_per_day", "b_bits", "t_sign_s", "p_fault_per_signing",
                  "p_released_invalid_given_fault", "n_campaign_trials_for_p_invalid",
                  "n_sign_scenario", "n_sign_per_year", "p_exploitable_given_released_invalid",
                  "lambda_per_year", "years_to_first_leak", "p_leak_3yr", "p_leak_5yr", "notes"]
    with open(out_path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(out_rows)
    print(f"{len(out_rows)} rows -> {out_path}")

    # Console summary: typical/typical scenario per orbit x algorithm.
    print("\nTypical-scenario summary (typ SEU rate x typ signing rate):")
    for row in out_rows:
        if row.get("seu_scenario") == "typ" and row.get("n_sign_scenario") == "typ":
            lam = row["lambda_per_year"]
            lam_str = f"{lam:.3e}" if isinstance(lam, float) else lam
            print(f"  {row['orbit']:6s} {row['algorithm']:8s} lambda/yr={lam_str}")


if __name__ == "__main__":
    main()

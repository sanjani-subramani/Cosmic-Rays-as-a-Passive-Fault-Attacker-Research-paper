#!/usr/bin/env python3
"""
Phase 2 Task C2c: ECDSA P-256 nonce-bias / HNP lattice recovery, as a
function of how many biased signatures are available.

Models a targeted fault that forces the top `bias_bits` bits of the
per-signature nonce k to zero (the same fault abstraction Naccache,
Nguyen, Tunstall, Whelan, "Experimenting with Faults, Lattices and the
DSA", PKC 2005, describe and that this project's attacks/ecdsa_fault.py
implements and already proved correct in results/positive_controls/).
This is a Python-level model of the fault's EFFECT on the nonce, not a
literal QEMU register-level re-injection on the real ARM binary -- that
distinction is stated plainly here and in docs/notes/phase2_taskC2_summary.md.

Signs MANY DIFFERENT messages (a fresh random hash per signature) under
the REAL RFC 6979 P-256 test private key, sweeps (bias_bits, m) pairs,
and records whether attacks.ecdsa_fault.recover_d_lattice_biased_nonce
recovers the true private key -- reporting, for each bias level, the
smallest number of signatures that achieved recovery.
"""
import csv
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "attacks"))
import p256  # noqa: E402
import ecdsa_fault as EF  # noqa: E402

N = p256.N
D_TRUE = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721 % N
Q = p256.scalar_mult(D_TRUE, p256.G)
BITLEN = N.bit_length()

BIAS_LEVELS = [8, 16, 24, 32, 40, 48, 56, 64]
M_LEVELS = [5, 10, 15, 20, 25, 30, 40, 50, 60, 80, 100]
SEEDS = [1, 2, 3]  # repeat each (bias, m) a few times for a less noisy threshold

OUT_CSV = ROOT / "results" / "raw" / "task_c2c_ecdsa_lattice_sweep.csv"


def make_signatures(m_count, bias_bits, seed):
    rng = random.Random(seed)
    B = 2 ** (BITLEN - bias_bits)
    sigs = []
    for _ in range(m_count):
        k = rng.randrange(1, B)
        r = p256.scalar_mult(k, p256.G)[0] % N
        h = rng.randrange(1, N)  # a different message's hash each time
        s = (pow(k, -1, N) * (h + r * D_TRUE)) % N
        sigs.append((r, s, h))
    return sigs


def main():
    rows = []
    for bias_bits in BIAS_LEVELS:
        for m_count in M_LEVELS:
            for seed in SEEDS:
                sigs = make_signatures(m_count, bias_bits, seed)
                d_rec = EF.recover_d_lattice_biased_nonce(sigs, bias_bits, Q, N)
                ok = (d_rec == D_TRUE)
                rows.append({"bias_bits": bias_bits, "m_signatures": m_count,
                              "seed": seed, "recovered": ok})
                print(f"bias={bias_bits:3d} m={m_count:3d} seed={seed}: "
                      f"{'PASS' if ok else 'fail'}")

    OUT_CSV.parent.mkdir(parents=True, exist_ok=True)
    with open(OUT_CSV, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["bias_bits", "m_signatures", "seed", "recovered"])
        w.writeheader()
        w.writerows(rows)

    print(f"\n-> {OUT_CSV}")
    print("\nSmallest m with recovery in ALL 3 seeds, per bias level:")
    for bias_bits in BIAS_LEVELS:
        threshold = None
        for m_count in M_LEVELS:
            results = [r["recovered"] for r in rows
                       if r["bias_bits"] == bias_bits and r["m_signatures"] == m_count]
            if all(results):
                threshold = m_count
                break
        print(f"  bias={bias_bits:3d} bits -> m >= {threshold if threshold else 'not reached (<=100)'}")


if __name__ == "__main__":
    main()

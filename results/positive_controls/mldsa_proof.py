#!/usr/bin/env python3
"""
Task D2 positive control: ML-DSA-44 fault attack (Groot Bruinderink & Pessl,
TCHES 2018), full-nonce-reuse variant.

Honesty note (stated up front, not hidden): this positive control uses a
SYNTHETIC secret polynomial s1 (small coefficients in [-eta,eta], the
correct range for ML-DSA-44) and a SYNTHETIC masking vector y, not values
extracted from a real PQClean key/signing run -- unpacking s1 out of
PQClean's packed FIPS-204 secret-key encoding was out of scope for this
pass (see docs/notes/phase2_taskD_summary.md). The challenge polynomials
c1, c2 ARE produced by this project's own implementation of the real,
published SampleInBall algorithm (FIPS 204 Algorithm 29), so the TARGETED
FAULT being proven here is: "the signer reuses the same masking vector y
for two signatures with different (real-shaped) challenges" -- exactly the
precondition Groot Bruinderink & Pessl's attack needs -- and the proof is
that attacks/mldsa_fault.py's linear-algebra solver then recovers s1
exactly from the two resulting z vectors.
"""
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent / "attacks"))
import mldsa_fault as M


def main():
    lines = []

    def log(s=""):
        print(s)
        lines.append(s)

    log("=== Task D2 positive control: ML-DSA-44 (Groot Bruinderink & Pessl TCHES 2018) ===")
    rng = random.Random(2018)  # fixed seed, reproducible

    s1_true = [rng.randint(-M.ETA, M.ETA) for _ in range(M.N)]
    y = [rng.randrange(M.Q) for _ in range(M.N)]
    c1 = M.sample_in_ball(b"trial-1-challenge-seed")
    c2 = M.sample_in_ball(b"trial-2-challenge-seed")
    log(f"secret s1 (synthetic, eta={M.ETA}) first 16 coeffs = {s1_true[:16]}")
    log(f"challenge c1 weight (nonzero count) = {sum(1 for x in c1 if x != 0)} (expected tau={M.TAU})")
    log(f"challenge c2 weight (nonzero count) = {sum(1 for x in c2 if x != 0)} (expected tau={M.TAU})")
    log(f"c1 == c2: {c1 == c2} (must be False for the attack's precondition)")

    def poly_mul_mod(c, s, q=M.Q, n=M.N):
        out = [0] * n
        for i in range(n):
            if c[i] == 0:
                continue
            for j in range(n):
                k = i + j
                if k < n:
                    out[k] = (out[k] + c[i] * s[j]) % q
                else:
                    out[k - n] = (out[k - n] - c[i] * s[j]) % q
        return out

    # TARGETED fault: z1 and z2 are computed with the SAME y (nonce reuse).
    z1 = [(y[i] + v) % M.Q for i, v in enumerate(poly_mul_mod(c1, s1_true))]
    z2 = [(y[i] + v) % M.Q for i, v in enumerate(poly_mul_mod(c2, s1_true))]

    log("\nTARGETED fault applied: z1 and z2 computed with the SAME masking vector y")
    log("(simulating the fault Groot Bruinderink & Pessl induce on the device)")

    recovered = M.recover_s1_from_nonce_reuse(c1, c2, z1, z2)
    log("\n--- attacks/mldsa_fault.py result ---")
    if recovered is None:
        log("RECOVERY FAILED: (c1 - c2) was singular as a convolution operator")
        ok = False
    else:
        log(f"recovered s1 first 16 coeffs = {recovered[:16]}")
        ok = recovered == s1_true
        log(f"recovered s1 == true s1 (all {M.N} coefficients): {ok}")

    log(f"\nPOSITIVE CONTROL RESULT: {'PASS' if ok else 'FAIL'}")

    out = Path(__file__).resolve().parent / "mldsa_proof_output.txt"
    out.write_text("\n".join(lines) + "\n")
    log(f"\n(saved to {out})")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

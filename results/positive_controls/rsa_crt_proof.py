#!/usr/bin/env python3
"""
Task D2 positive control: RSA-CRT (Bellcore attack), following:
    Dan Boneh, Richard A. DeMillo, Richard J. Lipton, "On the Importance of
    Eliminating Errors in Cryptographic Computations", J. Cryptology 14(2),
    2001, pp. 101-119.

This is a re-confirmation, not new work: the actual targeted fault was
already produced in Phase 1 by the Unicorn/Cortex-M harness
(harness/inject.py flipping bit 3 of the s1 CRT branch of
targets/rsa_crt_sign.c -- see results/phase1_positive_control.md for the
full run, including the countermeasure check and the 30/30 bit-sweep).
This script re-runs attacks/bellcore.py on that exact faulty signature so
all four algorithms' positive-control proofs live together under
results/positive_controls/, in the format Task D2 asks for.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent / "attacks"))
import bellcore  # noqa: E402

SIG_FAULTY = 604714977
M = 123456789
E = 11
N = 762726953
TRUE_P, TRUE_Q, TRUE_D = 28351, 26903, 69333791


def main():
    lines = []

    def log(s=""):
        print(s)
        lines.append(s)

    log("=== Task D2 positive control: RSA-CRT (Boneh-DeMillo-Lipton Bellcore attack) ===")
    log("Targeted fault: bit 3 of the s1 CRT branch, flipped during Unicorn/Cortex-M")
    log("emulation of targets/rsa_crt_sign.c (see results/phase1_positive_control.md).")
    log(f"\nfaulty signature = {SIG_FAULTY}")
    log(f"message m        = {M}, public e = {E}, public n = {N}")

    result = bellcore.recover_key(SIG_FAULTY, M, E, N)
    log(f"\n--- attacks/bellcore.py result ---\n{result}")

    p, q, d = result["p"], result["q"], result["d"]
    ok = ({p, q} == {TRUE_P, TRUE_Q}) and (d == TRUE_D) and (p * q == N)
    log(f"\nrecovered {{p,q}} == true {{p,q}}: {{p,q}} = {{{p},{q}}} vs true = {{{TRUE_P},{TRUE_Q}}}")
    log(f"recovered d == true d: {d == TRUE_D}")
    log(f"p*q == n: {p * q == N}")
    log(f"\nPOSITIVE CONTROL RESULT: {'PASS' if ok else 'FAIL'}")

    out = Path(__file__).resolve().parent / "rsa_crt_proof_output.txt"
    out.write_text("\n".join(lines) + "\n")
    log(f"\n(saved to {out})")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

"""
results/sweep_bellcore.py

Phase 1 positive-control sweep: for every bit position (0-14, since our toy
primes are 15-bit) and both CRT branches (s1, s2), run the signing harness
with that single bit flipped, then run the Bellcore gcd attack on the
resulting faulty signature. Prints a table and a summary count.

Run from the repo root:
    .venv\\Scripts\\python results\\sweep_bellcore.py
"""
import math
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "targets"))
sys.path.insert(0, str(ROOT / "harness"))

import key_setup  # noqa: E402
import inject  # noqa: E402


def main():
    key = key_setup.DEMO_KEY
    text_bytes, funcs = inject.load_object(inject.OBJ_PATH)

    results = []
    n_bits = key.p.bit_length()  # both p, q are ~15 bits here
    for bit in range(n_bits):
        for branch in ["s1", "s2"]:
            s1t, s2t, s1u, s2u, sig = inject.sign_with_fault(
                key.m, key.p, key.q, key.dp, key.dq, key.qinv,
                fault_branch=branch, fault_bit=bit,
                text_bytes=text_bytes, funcs=funcs,
            )
            diff = (pow(sig, key.e, key.n) - key.m) % key.n
            g = math.gcd(diff, key.n)
            recovered = g not in (0, 1, key.n)
            results.append((branch, bit, recovered, g))

    ok = sum(1 for r in results if r[2])
    print(f"{'branch':8}{'bit':5}{'recovered':11}{'factor found':14}")
    for branch, bit, recovered, g in results:
        print(f"{branch:8}{bit:<5}{str(recovered):11}{g:<14}")
    print(f"\n{ok}/{len(results)} fault cases recovered a nontrivial factor of N.")
    assert ok == len(results), "Expected every single-bit CRT-branch fault to be exploitable (Bellcore attack)."
    print("All single-bit faults on either CRT branch were exploitable, as predicted by the Bellcore attack.")


if __name__ == "__main__":
    main()

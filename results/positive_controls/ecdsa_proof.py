#!/usr/bin/env python3
"""
Task D2 positive control: ECDSA P-256 fault/nonce key recovery.

Two methods are proven here, both in attacks/ecdsa_fault.py:

(A) Same-r / corrupted-hash direct recovery -- the variant that Task C's
    actual single-bit-register fault campaign can realistically produce
    (see docs/notes/phase2_taskD_summary.md): a fault that corrupts the
    message digest h used internally while computing s, AFTER the nonce k
    (hence r) was already finalized. Brute-forces the flipped hash bit
    (consistent with this project's single-bit SEU fault model) and
    recovers d directly -- no lattice step needed.

(B) The paper's actual method -- Naccache, Nguyen, Tunstall, Whelan,
    "Experimenting with Faults, Lattices and the DSA", PKC 2005: a
    targeted fault zeroes the top bits of each nonce k_i across many
    signatures under the same key; a Hidden Number Problem lattice,
    reduced with fpylll's LLL, recovers d. Uses real P-256 arithmetic
    (attacks/p256.py, self-verified against the RFC 6979 vector) and the
    same real private key already used throughout this project.

Both use the real RFC 6979 Appendix A.2.5 test-vector private key.
"""
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent / "attacks"))
import p256  # noqa: E402
import ecdsa_fault as EF  # noqa: E402

D_TRUE = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721 % p256.N


def main():
    lines = []

    def log(s=""):
        print(s)
        lines.append(s)

    ok_a = run_method_a(log)
    log("")
    ok_b = run_method_b(log)

    overall = ok_a and ok_b
    log(f"\n=== OVERALL POSITIVE CONTROL RESULT: {'PASS' if overall else 'FAIL'} ===")

    out = Path(__file__).resolve().parent / "ecdsa_proof_output.txt"
    out.write_text("\n".join(lines) + "\n")
    log(f"\n(saved to {out})")
    return 0 if overall else 1


def run_method_a(log):
    log("=== Method A: same-r, corrupted-hash direct recovery ===")
    Q = p256.scalar_mult(D_TRUE, p256.G)
    n = p256.N
    k = 0xA6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60 % n  # RFC6979 vector's k
    R = p256.scalar_mult(k, p256.G)
    r = R[0] % n
    h_true = 0xAF2BDBE1AA9B6EC1E2ADE1D694F41FC71A831D0268E9891562113D8A62ADD1BF
    s_true = (pow(k, -1, n) * (h_true + r * D_TRUE)) % n
    log(f"baseline (r, s_true) = ({r:x}, {s_true:x})")

    # TARGETED fault: flip bit 17 of the hash as used internally while
    # computing s (r is unaffected -- k/r were already finalized).
    FLIP_BIT = 17
    h_faulty = h_true ^ (1 << FLIP_BIT)
    s_faulty = (pow(k, -1, n) * (h_faulty + r * D_TRUE)) % n
    log(f"TARGETED fault: hash bit {FLIP_BIT} flipped; faulty s = {s_faulty:x}")

    result = EF.recover_d_same_r_bruteforce_bitflip(r, h_true, s_true, s_faulty, Q, n)
    if result is None:
        log("RECOVERY FAILED")
        return False
    d_rec, bit_found = result
    ok = (d_rec == D_TRUE) and (bit_found == FLIP_BIT)
    log(f"recovered d = {d_rec:x} (match: {d_rec == D_TRUE}), "
        f"recovered flipped bit = {bit_found} (match: {bit_found == FLIP_BIT})")
    log(f"Method A result: {'PASS' if ok else 'FAIL'}")
    return ok


def run_method_b(log):
    log("=== Method B: biased-nonce lattice recovery (Naccache-Nguyen-Tunstall-Whelan, PKC 2005) ===")
    n = p256.N
    Q = p256.scalar_mult(D_TRUE, p256.G)
    rng = random.Random(20050123)  # fixed seed; PKC 2005 publication date, reproducible
    bitlen = n.bit_length()
    BIAS_BITS = 48   # top 48 bits of each nonce forced to zero by the targeted fault
    M_SIGS = 30
    B = 2 ** (bitlen - BIAS_BITS)

    sigs = []
    for _ in range(M_SIGS):
        k_i = rng.randrange(1, B)  # TARGETED fault: top BIAS_BITS bits are zero
        r_i = p256.scalar_mult(k_i, p256.G)[0] % n
        h_i = rng.randrange(1, n)  # distinct synthetic message digest per signature
        s_i = (pow(k_i, -1, n) * (h_i + r_i * D_TRUE)) % n
        sigs.append((r_i, s_i, h_i))

    log(f"{M_SIGS} signatures generated, each with top {BIAS_BITS} nonce bits forced to 0 "
        f"(k_i < 2**{bitlen - BIAS_BITS})")
    d_rec = EF.recover_d_lattice_biased_nonce(sigs, BIAS_BITS, Q, n)
    ok = (d_rec == D_TRUE)
    log(f"recovered d = {('0x%x' % d_rec) if d_rec is not None else None}")
    log(f"true d      = 0x{D_TRUE:x}")
    log(f"Method B result: {'PASS' if ok else 'FAIL'}")
    if not ok:
        log("(if FAIL: this LLL-only implementation needed more signatures/bias margin than "
            "Naccache et al.'s DSA setting, which used a smaller 160-bit group order and/or "
            "BKZ; see docs/notes/phase2_taskD_summary.md)")
    return ok


if __name__ == "__main__":
    sys.exit(main())

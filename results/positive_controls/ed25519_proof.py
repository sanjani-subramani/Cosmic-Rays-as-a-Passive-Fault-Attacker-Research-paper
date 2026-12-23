#!/usr/bin/env python3
"""
Task D2 positive control: Ed25519 fault attack (Romailler-Pelissier, FDTC
2017). Constructs a TARGETED fault -- a single-byte corruption of the
internal EdDSA challenge c -- analogous to what their voltage-glitch attack
produces on real hardware, and confirms attacks/ed25519_fault.py recovers
the exact secret scalar `a` from the resulting faulty signature plus one
legitimate signature of the same message.

Uses the same RFC 8032 TEST 1 seed/public key already used throughout this
project (targets/correctness_tests/test_ed25519.c, targets/arm_linux/ed25519_sign.c).
"""
import hashlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent / "attacks"))
import ed25519_fault as E

SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
PK = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
MESSAGE = b""  # same fixed message as targets/arm_linux/ed25519_sign.c


def expand_seed(seed):
    h = hashlib.sha512(seed).digest()
    a = bytearray(h[:32])
    a[0] &= 248
    a[31] &= 127
    a[31] |= 64
    return int.from_bytes(bytes(a), "little"), h[32:64]


def main():
    lines = []

    def log(s=""):
        print(s)
        lines.append(s)

    log("=== Task D2 positive control: Ed25519 (Romailler-Pelissier FDTC 2017) ===")
    a_true_raw, prefix = expand_seed(SEED)
    # The clamped scalar from SHA-512 expansion can be numerically >= L (the
    # Ed25519 group order); every signing/verification operation on it is
    # implicitly mod L, so the attack can only recover (and is only
    # expected to recover) a_true_raw mod L, which is operationally the
    # exact same secret scalar.
    a_true = a_true_raw % E.L
    log(f"seed (RFC 8032 TEST 1)   = {SEED.hex()}")
    log(f"public key A             = {PK.hex()}")

    r = int.from_bytes(hashlib.sha512(prefix + MESSAGE).digest(), "little") % E.L
    R_point = E.scalar_mult(r, E.B_POINT)
    R_bytes = E.point_compress(R_point)
    c = E.challenge(R_bytes, PK, MESSAGE)
    S0 = (r + c * a_true) % E.L
    log(f"R (nonce point)           = {R_bytes.hex()}")
    log(f"baseline signature (R,S0) = {(R_bytes + S0.to_bytes(32,'little')).hex()}")

    # Confirm this baseline is a genuine, independently-verifiable signature.
    assert E.point_compress(E.scalar_mult(S0, E.B_POINT)) == E.point_compress(
        E.point_add(R_point, E.scalar_mult(c, E.scalar_mult(a_true, E.B_POINT)))
    ), "baseline signature failed self-check"
    log("baseline signature self-check: PASS")

    # Targeted fault: flip challenge byte at position 7 from its true value
    # to a different, arbitrary value (0xAA), exactly the kind of single
    # byte error Romailler & Pelissier's glitch produced on the challenge
    # hash's use inside the signer (R is unaffected -- it was already
    # computed and released before this point).
    FAULT_POS = 7
    c_bytes = bytearray(c.to_bytes(32, "little"))
    true_byte = c_bytes[FAULT_POS]
    fault_byte = 0xAA if true_byte != 0xAA else 0x55
    c_bytes[FAULT_POS] = fault_byte
    c_faulty = int.from_bytes(bytes(c_bytes), "little") % E.L
    S_f = (r + c_faulty * a_true) % E.L
    log(f"\nTARGETED fault: challenge byte[{FAULT_POS}] "
        f"0x{true_byte:02x} -> 0x{fault_byte:02x}")
    log(f"faulty signature (R,S_f)  = {(R_bytes + S_f.to_bytes(32,'little')).hex()}")

    result = E.recover_scalar_from_fault(R_bytes, S0, S_f, PK, MESSAGE, verbose=False)
    log("\n--- attacks/ed25519_fault.py result ---")
    if result is None:
        log("RECOVERY FAILED (no candidate matched the public key)")
        ok = False
    else:
        a_rec, pos, tb, fb = result
        log(f"recovered scalar a        = {a_rec}")
        log(f"recovered byte position   = {pos} (true fault position: {FAULT_POS})")
        log(f"recovered true/faulty byte= 0x{tb:02x} -> 0x{fb:02x}")
        ok = (a_rec == a_true) and (pos == FAULT_POS) and (tb == true_byte) and (fb == fault_byte)
        log(f"matches true secret scalar a: {a_rec == a_true}")
        log(f"matches true fault location/value: {pos == FAULT_POS and tb == true_byte and fb == fault_byte}")

    log(f"\nPOSITIVE CONTROL RESULT: {'PASS' if ok else 'FAIL'}")

    out = Path(__file__).resolve().parent / "ed25519_proof_output.txt"
    out.write_text("\n".join(lines) + "\n")
    log(f"\n(saved to {out})")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

"""
attacks/ed25519_fault.py

Ed25519 / EdDSA fault attack, following:
    Yolan Romailler and Sylvain Pelissier, "Practical Fault Attack against
    the Ed25519 and EdDSA Signature Schemes", FDTC 2017, pp. 17-24.
    DOI: 10.1109/FDTC.2017.12

Their attack glitches the device during the computation of the challenge
hash c = H(R || A || M), causing a single-byte error in the value of c as
*used internally* by the signer (while R, which is computed from the nonce
r before the hash step, is unaffected and is released correctly). Comparing
the resulting faulty signature against a legitimate signature of the SAME
message (same R, since r did not change) and brute-forcing the corrupted
byte's position and value recovers the secret scalar `a` -- "half" of the
expanded Ed25519 secret key (the other half, `prefix`, is only used to
derive the nonce r and is not recovered by this attack, exactly as stated
in the paper).

Mathematics: EdDSA signing computes
    S = r + c * a  (mod L)
for the correct challenge c. If the signing device used a corrupted
c_f = c with one byte flipped to an unrelated value, it instead released
    S_f = r + c_f * a  (mod L)
Given a second, un-faulted signature (R, S0) of the SAME message (so the
same r, hence S0 = r + c*a mod L):
    S0 - S_f = (c - c_f) * a  (mod L)
For each of the 32*256 (position, byte value) candidates for c_f that
differ from the true c in exactly one byte, compute
    a_candidate = (S0 - S_f) * inverse(c - c_f, L)  (mod L)
and accept the candidate whose a_candidate * B encodes to the known public
key A. This is a closed-form, non-lattice recovery (no lattice step is
needed for this attack; Task D's lattice requirement applies to ECDSA).

This module implements plain Ed25519 (twisted Edwards curve) arithmetic
from the public RFC 8032 constants/formulas -- used here only on the
*attacker* side, to verify candidate secret scalars against the public key
and to recompute the public challenge hash. It is independent of, and does
not modify, the real libsodium code used for actual signing in Task B/C.
"""
import hashlib

P = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493
D = 37095705934669439343138083508754565189542113879843219016388785533085940283555
BX = 15112221349535400772501151409588531511454012693041857206046113283949847762202
BY = 46316835694926478169428394003475163141307993866256225615783033603165251855960


def inv(a, m):
    return pow(a, -1, m)


def sqrt_mod_p(a):
    """One of the two square roots of a mod p (RFC 8032 recover_x method)."""
    exp = (P + 3) // 8
    x = pow(a, exp, P)
    if (x * x - a) % P != 0:
        x = (x * pow(2, (P - 1) // 4, P)) % P
    return x


def point_add(P1, P2):
    (x1, y1, z1, t1) = P1
    (x2, y2, z2, t2) = P2
    A = (y1 - x1) * (y2 - x2) % P
    B = (y1 + x1) * (y2 + x2) % P
    C = t1 * 2 * D % P * t2 % P
    Dd = z1 * 2 % P * z2 % P
    E = B - A
    F = Dd - C
    G = Dd + C
    H = B + A
    return (E * F % P, G * H % P, F * G % P, E * H % P)


def point_double(P1):
    return point_add(P1, P1)


def scalar_mult(k, P1):
    result = (0, 1, 1, 0)  # neutral element in extended coords
    addend = P1
    while k > 0:
        if k & 1:
            result = point_add(result, addend)
        addend = point_double(addend)
        k >>= 1
    return result


def to_affine(P1):
    (x, y, z, _t) = P1
    zinv = inv(z, P)
    return (x * zinv % P, y * zinv % P)


def point_compress(P1):
    x, y = to_affine(P1)
    out = bytearray(y.to_bytes(32, "little"))
    if x & 1:
        out[31] |= 0x80
    return bytes(out)


B_POINT = (BX % P, BY % P, 1, (BX * BY) % P)


def sha512(*chunks):
    h = hashlib.sha512()
    for c in chunks:
        h.update(c)
    return h.digest()


def challenge(R_bytes, A_bytes, message):
    return int.from_bytes(sha512(R_bytes, A_bytes, message), "little") % L


def recover_scalar_from_fault(R_bytes, S0_int, Sf_int, A_bytes, message, verbose=False):
    """Given a legitimate signature's S (S0_int) and a faulty signature's S
    (Sf_int) of the SAME message under the SAME R (i.e. R_bytes is common to
    both -- the caller must have already checked this), brute-force the
    single corrupted byte of the challenge and recover the secret scalar a.
    Returns (a, byte_pos, true_byte, faulty_byte) on success, or None.
    """
    c = challenge(R_bytes, A_bytes, message)
    c_bytes = c.to_bytes(32, "little")
    diff_S = (S0_int - Sf_int) % L

    for pos in range(32):
        true_byte = c_bytes[pos]
        for val in range(256):
            if val == true_byte:
                continue
            cf_bytes = bytearray(c_bytes)
            cf_bytes[pos] = val
            c_f = int.from_bytes(bytes(cf_bytes), "little") % L
            delta = (c - c_f) % L
            if delta == 0:
                continue
            try:
                a_candidate = (diff_S * inv(delta, L)) % L
            except ValueError:
                continue
            if point_compress(scalar_mult(a_candidate, B_POINT)) == A_bytes:
                if verbose:
                    print(f"recovered a, corrupted byte pos={pos} true=0x{true_byte:02x} faulty=0x{val:02x}")
                return (a_candidate, pos, true_byte, val)
    return None


if __name__ == "__main__":
    # Smoke test only; see results/positive_controls/ed25519_proof.py for the
    # full, saved positive control (Task D2).
    print("attacks/ed25519_fault.py: module import OK")

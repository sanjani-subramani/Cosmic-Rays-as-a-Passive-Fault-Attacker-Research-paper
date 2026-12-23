"""
attacks/p256.py

Minimal, from-scratch NIST P-256 (secp256r1) elliptic-curve arithmetic,
used only on the ATTACKER side by attacks/ecdsa_fault.py (to verify
candidate recovered private keys against the public key, and to build
synthetic signatures for the Task D2 positive control). Independent of,
and does not modify, the real TF-PSA-Crypto code used for actual signing
in Task B/C.

Curve parameters are the standard, published NIST P-256 / SEC2 "secp256r1"
constants (FIPS 186-4 / SEC 2 recommended domain parameters), used here as
public constants, not as research data requiring a citation of its own.
Self-verified below against the real RFC 6979 Appendix A.2.5 test vector
already used in targets/correctness_tests/test_ecdsa.c and
targets/arm_linux/ecdsa_sign.c.
"""
P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
A = P - 3
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5

G = (GX, GY)
INF = None


def inv(a, m):
    return pow(a, -1, m)


def point_add(p1, p2):
    if p1 is INF:
        return p2
    if p2 is INF:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % P == 0:
        return INF
    if p1 == p2:
        lam = (3 * x1 * x1 + A) * inv(2 * y1 % P, P) % P
    else:
        lam = (y2 - y1) * inv((x2 - x1) % P, P) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)


def scalar_mult(k, pt):
    result = INF
    addend = pt
    while k > 0:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return result


def is_on_curve(pt):
    if pt is INF:
        return True
    x, y = pt
    return (y * y - (x * x * x + A * x + B)) % P == 0


if __name__ == "__main__":
    # Self-check against RFC 6979 Appendix A.2.5 (P-256/SHA-256), the same
    # vector used in targets/correctness_tests/test_ecdsa.c.
    assert is_on_curve(G), "G not on curve"
    d = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721 % N
    h = 0xAF2BDBE1AA9B6EC1E2ADE1D694F41FC71A831D0268E9891562113D8A62ADD1BF
    k = 0xA6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60
    r_expected = 0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716
    s_expected = 0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8

    R = scalar_mult(k, G)
    r = R[0] % N
    s = (inv(k, N) * (h + r * d)) % N
    assert r == r_expected, f"r mismatch: {r:x} vs {r_expected:x}"
    assert s == s_expected, f"s mismatch: {s:x} vs {s_expected:x}"
    print("attacks/p256.py self-check against RFC 6979 Appendix A.2.5: PASS")

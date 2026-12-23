"""
attacks/mldsa_fault.py

ML-DSA-44 (Dilithium) fault attack, following:
    Leon Groot Bruinderink and Peter Pessl, "Differential Fault Attacks on
    Deterministic Lattice Signatures", IACR TCHES 2018(3), pp. 21-43.
    DOI: 10.13154/tches.v2018.i3.21-43

Their core finding: a single random fault during deterministic lattice
signing (Dilithium, qTESLA) can force the same masking/nonce vector `y` to
be reused across two signing operations with different challenges. Given
two such signatures, subtracting the two "z = y + c*s1 (mod q)" relations
cancels the unknown y and leaves a linear equation in the small secret
polynomial vector s1, which the paper solves with linear algebra (and, for
partial-leakage variants, lattice-basis reduction).

This module implements the full-reuse, pure linear-algebra case (no
lattice step is needed for this particular variant; the paper itself notes
full nonce reuse is solvable this way, with lattice reduction reserved for
its PARTIAL-reuse variant, which this module does not implement -- see
docs/notes/phase2_taskD_summary.md for that scope limitation). Only one
polynomial (s1[0], the first row of the secret vector s1) is recovered
here to demonstrate the method; recovering the rest of s1 (and s2) is
mechanically identical, run once per polynomial.

ML-DSA-44 public parameters (FIPS 204 Table 1):
    n = 256, q = 8380417, k = 4, l = 4, eta = 2, tau = 39

SampleInBall (the public challenge-generation algorithm, FIPS 204
Algorithm 29) is reimplemented here from the published specification, used
only on the attacker side to interpret/construct challenge polynomials;
it is independent of, and does not modify, the real PQClean code used for
actual signing in Task B/C.
"""
import hashlib

N = 256
Q = 8380417
ETA = 2
TAU = 39


def sample_in_ball(seed: bytes, tau: int = TAU, n: int = N):
    """FIPS 204 Algorithm 29. Returns a length-n list of {-1,0,1}, exactly
    `tau` nonzero entries."""
    shake = hashlib.shake_256(seed)
    stream = shake.digest(8 + 256)  # 8 sign bytes + plenty of rejection bytes
    sign_bits = int.from_bytes(stream[:8], "little")
    pos = 8
    c = [0] * n
    for i in range(n - tau, n):
        while True:
            if pos >= len(stream):
                stream += hashlib.shake_256(seed).digest(len(stream) + 256)
            j = stream[pos]
            pos += 1
            if j <= i:
                break
        c[i] = c[j]
        c[j] = -1 if (sign_bits & 1) else 1
        sign_bits >>= 1
    return c


def poly_mod_q(poly, q=Q):
    return [x % q for x in poly]


def build_negacyclic_matrix(c, q=Q, n=N):
    """Matrix M such that M @ s (mod q) == coefficients of c*s mod (x^n+1, q)."""
    M = [[0] * n for _ in range(n)]
    for k in range(n):
        row = M[k]
        for j in range(n):
            idx = k - j
            if idx < 0:
                row[j] = (-c[idx + n]) % q
            else:
                row[j] = c[idx] % q
    return M


def solve_mod_q(M, b, q=Q):
    """Gaussian elimination mod prime q. Returns the solution vector, or
    None if the system is singular (reports this, does not guess)."""
    n = len(b)
    A = [row[:] + [b[i] % q] for i, row in enumerate(M)]
    for col in range(n):
        pivot = None
        for r in range(col, n):
            if A[r][col] % q != 0:
                pivot = r
                break
        if pivot is None:
            return None  # singular; honestly reported by the caller
        A[col], A[pivot] = A[pivot], A[col]
        inv = pow(A[col][col], q - 2, q)
        A[col] = [(x * inv) % q for x in A[col]]
        for r in range(n):
            if r != col and A[r][col] != 0:
                factor = A[r][col]
                A[r] = [(A[r][k] - factor * A[col][k]) % q for k in range(n + 1)]
    return [A[r][n] for r in range(n)]


def center(coeffs, q=Q):
    return [c - q if c > q // 2 else c for c in coeffs]


def recover_s1_from_nonce_reuse(c1, c2, z1, z2, q=Q, n=N):
    """Given two signature components sharing the same masking vector y:
        z1 = y + c1*s1 (mod q), z2 = y + c2*s1 (mod q)
    recovers s1 (one polynomial of the secret vector) by solving
        (c1 - c2) * s1 = z1 - z2  (mod q).
    Returns the centered coefficient list, or None if (c1-c2) is singular
    as a convolution operator over this ring (reported honestly, not
    guessed around -- see Groot Bruinderink & Pessl \u00a7 on using lattice
    reduction for the cases this simple solve cannot resolve)."""
    c_diff = [(a - b) % q for a, b in zip(c1, c2)]
    z_diff = [(a - b) % q for a, b in zip(z1, z2)]
    M = build_negacyclic_matrix(c_diff, q, n)
    sol = solve_mod_q(M, z_diff, q)
    if sol is None:
        return None
    return center(sol, q)


if __name__ == "__main__":
    print("attacks/mldsa_fault.py: module import OK")

/*
 * rsa_crt_sign.c
 *
 * Minimal, from-scratch RSA-CRT signing routine for Cortex-M (Thumb),
 * written for this project. This is NOT derived from mbedTLS or any other
 * library; it implements the textbook RSA-CRT signing algorithm described in
 * standard references:
 *   - PKCS#1 (RSA Cryptography Standard), CRT-based private-key operation.
 *   - Boneh, DeMillo, Lipton, "On the Importance of Eliminating Errors in
 *     Cryptographic Computations", J. Cryptology 14(2), 2001 (the paper that
 *     also describes the fault attack this file is a target for).
 *
 * SCOPE NOTE (read before citing in the paper): for engineering feasibility
 * inside this laptop-only, Phase-1 time budget, the modulus here is a
 * REDUCED-SIZE demonstration RSA (two ~15-bit primes, N < 2^30), not a real
 * RSA-2048 key. All arithmetic deliberately stays inside plain 32-bit
 * unsigned integers (no 64-bit multiply/divide), so the compiled code calls
 * no runtime helper library (no __aeabi_uldivmod etc.) and runs standalone
 * in Unicorn using only the Cortex-M3 hardware UDIV/SDIV instructions for
 * the one division needed (in the extended-Euclid step, computed offline in
 * Python for key setup -- modinv32 is kept here for completeness but is not
 * on the emulated signing path). The CRT signing algorithm, the fault
 * location, and the Bellcore recovery are structurally identical to the
 * 2048-bit case; only the integer width differs. Scaling to RSA-2048
 * requires a real bignum library and is left to Phase 2 (we will use
 * mbedTLS's bignum module then, citing it explicitly).
 *
 * This file exposes THREE small, independently callable functions instead
 * of one monolithic signing routine, specifically so the fault-injection
 * harness (harness/inject.py) can run the two CRT branches as separate
 * Unicorn calls and corrupt the emulated-memory/register value holding one
 * branch's result in between -- modelling a single-event upset that hits
 * the CRT intermediate value while it sits in SRAM or a register during
 * signing, exactly as described in Boneh-DeMillo-Lipton (one faulty CRT
 * half, one correct CRT half):
 *
 *   s1 = crt_branch(m, p, dp)      -- "dp branch": m^dp mod p
 *   s2 = crt_branch(m, q, dq)      -- "dq branch": m^dq mod q
 *   [harness may flip one bit of s1 here, in emulated memory]
 *   s  = crt_combine(s1, s2, p, q, qinv)
 *
 * Each function has four or fewer 32-bit arguments, so under the standard
 * ARM AAPCS calling convention every argument fits in registers r0-r3 and
 * no stack-passed arguments are needed -- this keeps the Unicorn call
 * harness simple and avoids layout fragility.
 */

#include <stdint.h>

typedef uint32_t u32;

/* mulmod32: (a*b) mod m, for m < 2^15, using add-and-double so no
 * intermediate value ever exceeds 2*m (< 2^16): always safe in a u32, no
 * overflow, no 64-bit arithmetic. */
static u32 mulmod32(u32 a, u32 b, u32 m) {
    u32 result = 0;
    a = a % m;
    while (b > 0) {
        if (b & 1u) {
            result = result + a;
            if (result >= m) result -= m;
        }
        a = a + a;
        if (a >= m) a -= m;
        b >>= 1;
    }
    return result;
}

/* modexp32: base^exp mod m, via square-and-multiply, using mulmod32 only. */
static u32 modexp32(u32 base, u32 exp, u32 m) {
    u32 result = 1 % m;
    u32 b = base % m;
    while (exp > 0) {
        if (exp & 1u) {
            result = mulmod32(result, b, m);
        }
        exp >>= 1;
        b = mulmod32(b, b, m);
    }
    return result;
}

/* crt_branch: one half of RSA-CRT signing: m^d mod pq, where pq is p or q
 * and d is dp or dq respectively. Called twice by the harness, once for
 * each CRT branch, as two separate Unicorn invocations. */
u32 crt_branch(u32 m, u32 pq, u32 d) {
    return modexp32(m % pq, d, pq);
}

/* crt_combine: combines the two (possibly faulted) CRT branch results into
 * the final signature:
 *   h = qinv * (s1 - s2) mod p
 *   s = s2 + h * q
 */
u32 crt_combine(u32 s1, u32 s2, u32 p, u32 q, u32 qinv) {
    int32_t diff = (int32_t)s1 - (int32_t)s2;
    u32 diff_mod_p = (u32)(diff < 0 ? diff + (int32_t)p : diff);
    u32 h = mulmod32(qinv, diff_mod_p, p);
    u32 sig = s2 + h * q;
    return sig;
}

/* verify_before_release: standard countermeasure. Recomputes s^e mod N and
 * compares to m. Returns 1 if the signature is valid (release it), 0 if it
 * must be suppressed (fault detected). */
int verify_before_release(u32 sig, u32 e, u32 n, u32 m) {
    u32 check = modexp32(sig, e, n);
    return check == (m % n);
}

/* modinv32: modular inverse of a mod m via extended Euclid. Kept here for
 * completeness/documentation of how qinv is derived; NOT used on the
 * emulated signing path (qinv is precomputed offline in Python key setup,
 * matching how a real device would store it rather than recompute it on
 * every signature). */
u32 modinv32(int32_t a, int32_t m) {
    int32_t t = 0, newt = 1;
    int32_t r = m, newr = a;
    while (newr != 0) {
        int32_t quotient = r / newr;
        int32_t tmp_t = t - quotient * newt;
        t = newt; newt = tmp_t;
        int32_t tmp_r = r - quotient * newr;
        r = newr; newr = tmp_r;
    }
    if (t < 0) t += m;
    return (u32)t;
}

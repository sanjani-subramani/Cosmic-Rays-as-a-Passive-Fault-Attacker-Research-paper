/* ARM Linux (armhf) target binary for Task E's cross-check: the SAME
 * RSA-CRT algorithm as targets/rsa_crt_sign.c (Phase 1's Unicorn
 * bare-metal Cortex-M target), compiled instead as a normal ARM Linux
 * user-mode process so it can be fault-injected under qemu-arm + gdb,
 * exactly like Task C/C2's ECDSA/Ed25519/ML-DSA ARM Linux targets.
 *
 * The three signing functions below are copied verbatim from
 * targets/rsa_crt_sign.c (see that file for the algorithm citation and
 * scope note on the reduced-size demo key) -- this is deliberate, not a
 * second implementation: Task E's whole point is to check that the SAME
 * algorithm's measured exploitable rate agrees across two different
 * emulators, not to compare two different RSA-CRT implementations.
 *
 * Usage: rsa_crt_sign [decimal message]  (defaults to the fixed demo
 * message if omitted, matching targets/key_setup.py's DEMO_KEY). */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

typedef uint32_t u32;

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

/* FAULT_POINT: the injector breaks on crt_branch (called twice: once for
 * the p branch, once for the q branch) and on crt_combine. */
u32 crt_branch(u32 m, u32 pq, u32 d) {
    return modexp32(m % pq, d, pq);
}

u32 crt_combine(u32 s1, u32 s2, u32 p, u32 q, u32 qinv) {
    int32_t diff = (int32_t)s1 - (int32_t)s2;
    u32 diff_mod_p = (u32)(diff < 0 ? diff + (int32_t)p : diff);
    u32 h = mulmod32(qinv, diff_mod_p, p);
    u32 sig = s2 + h * q;
    return sig;
}

/* Same reduced-size demo key as targets/key_setup.py's DEMO_KEY. */
#define P 28351u
#define Q 26903u
#define N 762726953u
#define E 11u
#define DP 18041u
#define DQ 7337u
#define QINV 8752u
#define DEFAULT_M 123456789u

int main(int argc, char **argv) {
    u32 m = (argc > 1) ? (u32)strtoul(argv[1], NULL, 10) : DEFAULT_M;
    m = m % N;

    u32 s1 = crt_branch(m, P, DP);
    u32 s2 = crt_branch(m, Q, DQ);
    u32 sig = crt_combine(s1, s2, P, Q, QINV);

    printf("SIG:%u\n", sig);
    printf("M:%u\n", m);

    u32 check = modexp32(sig, E, N);
    printf("VERIFY:%d\n", check == m ? 0 : 1);
    return 0;
}

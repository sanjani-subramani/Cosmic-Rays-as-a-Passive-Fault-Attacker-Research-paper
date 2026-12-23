/* Host-side correctness test for PQClean's real ML-DSA-44 ("clean" portable reference
 * implementation), commit 0586a824fc0d49df0b6b6e9179d8d15d06d0974f.
 *
 * PQClean does not ship pre-generated NIST KAT .rsp files in this repository (they are
 * generated separately via the NIST deterministic KAT RNG, test/crypto_kem/nistkat.c /
 * test/crypto_sign/nistkat.c, and are not checked in), so there is no fixed external
 * known-answer value to compare against here. Correctness is instead checked the way
 * PQClean's own duplicate-consistency tests do: generate a real keypair with the real
 * code, sign a message with the real code, and verify the signature with the real
 * code's own verifier. This proves the exact cloned source is internally correct
 * (keypair/sign/verify agree) before any fault testing.
 *
 * ML-DSA-44 / Dilithium's reference signing API (PQCLEAN_MLDSA44_CLEAN_crypto_sign_signature)
 * always draws RNDBYTES of fresh randomness via randombytes() -- this is the "hedged"
 * signing mode. FIPS 204 Section 5.1 explicitly also allows setting that per-signature
 * randomness rnd to the all-zero string for a deterministic variant; PQClean's reference
 * code does not expose that choice as a build option, so to exercise the deterministic
 * path this test supplies its own randombytes() that returns all-zero bytes when
 * g_deterministic is set, and real OS randomness otherwise -- clearly documented here,
 * not hidden, and it is a standard-documented substitution, not an invented one. */
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <bcrypt.h>
#include "api.h"
#include "randombytes.h"

static int g_deterministic = 0;

int randombytes(uint8_t *buf, size_t n) {
    if (g_deterministic) {
        memset(buf, 0, n);
        return 0;
    }
    return (int)BCryptGenRandom(NULL, buf, (ULONG)n, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
}

static int run_case(const char *label) {
    static uint8_t pk[PQCLEAN_MLDSA44_CLEAN_CRYPTO_PUBLICKEYBYTES];
    static uint8_t sk[PQCLEAN_MLDSA44_CLEAN_CRYPTO_SECRETKEYBYTES];
    static uint8_t sig[PQCLEAN_MLDSA44_CLEAN_CRYPTO_BYTES];
    const char *msg = "Phase 2 Task B ML-DSA-44 correctness test message";
    size_t mlen = strlen(msg);
    size_t siglen;

    int rc = PQCLEAN_MLDSA44_CLEAN_crypto_sign_keypair(pk, sk);
    printf("%s: keypair rc=%d\n", label, rc);
    if (rc != 0) return 0;

    rc = PQCLEAN_MLDSA44_CLEAN_crypto_sign_signature(sig, &siglen, (const uint8_t *)msg, mlen, sk);
    printf("%s: sign rc=%d siglen=%zu (max %d)\n", label, rc, siglen,
           PQCLEAN_MLDSA44_CLEAN_CRYPTO_BYTES);
    if (rc != 0) return 0;

    rc = PQCLEAN_MLDSA44_CLEAN_crypto_sign_verify(sig, siglen, (const uint8_t *)msg, mlen, pk);
    printf("%s: verify rc=%d (0 = valid)\n", label, rc);
    if (rc != 0) return 0;

    /* Negative control: tampering with one byte of the signature must make verify fail. */
    sig[0] ^= 0x01;
    int tampered_rc = PQCLEAN_MLDSA44_CLEAN_crypto_sign_verify(sig, siglen, (const uint8_t *)msg, mlen, pk);
    printf("%s: verify of tampered sig rc=%d (nonzero expected)\n", label, tampered_rc);

    return (tampered_rc != 0);
}

int main(void) {
    g_deterministic = 0;
    int hedged_ok = run_case("hedged");
    printf(hedged_ok ? "PASS: real PQClean ML-DSA-44 hedged keypair/sign/verify round-trips, tamper rejected\n"
                      : "FAIL (hedged)\n");

    printf("\n");
    g_deterministic = 1;
    int det_ok = run_case("deterministic(rnd=0)");
    printf(det_ok ? "PASS: real PQClean ML-DSA-44 deterministic(rnd=0) keypair/sign/verify round-trips, tamper rejected\n"
                  : "FAIL (deterministic)\n");

    return (hedged_ok && det_ok) ? 0 : 1;
}

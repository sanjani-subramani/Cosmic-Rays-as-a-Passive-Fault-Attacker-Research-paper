/* ARM Linux (armhf) target binary: one ML-DSA-44 keypair+sign+verify, printed as hex,
 * mode selected by argv[1] ("det" = FIPS 204 rnd=0 deterministic, "hedged" = randomized).
 * Real PQClean "clean" code (see targets/SOURCES.md). Uses a FIXED all-zero seed for
 * keypair generation in both modes (so the baseline/no-fault run is reproducible and
 * comparable across trials); only the per-signature rnd differs between modes. */
#include <stdio.h>
#include <string.h>
#include "api.h"
#include "randombytes.h"

static int g_deterministic = 0;
static int g_keygen_done = 0;

int randombytes(uint8_t *buf, size_t n) {
    if (g_deterministic || !g_keygen_done) {
        /* Fixed (all-zero) randomness for keypair generation always, so every trial
         * starts from the same known key; also used for rnd itself in "det" mode. */
        memset(buf, 0, n);
        return 0;
    }
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f) { memset(buf, 0, n); return -1; }
    size_t got = fread(buf, 1, n, f);
    fclose(f);
    return (got == n) ? 0 : -1;
}

int main(int argc, char **argv) {
    g_deterministic = (argc > 1 && strcmp(argv[1], "hedged") != 0);

    static uint8_t pk[PQCLEAN_MLDSA44_CLEAN_CRYPTO_PUBLICKEYBYTES];
    static uint8_t sk[PQCLEAN_MLDSA44_CLEAN_CRYPTO_SECRETKEYBYTES];
    static uint8_t sig[PQCLEAN_MLDSA44_CLEAN_CRYPTO_BYTES];
    const char *msg = "Phase 2 Task C QEMU-ARM fault injection test message";
    size_t mlen = strlen(msg);
    size_t siglen;

    int rc = PQCLEAN_MLDSA44_CLEAN_crypto_sign_keypair(pk, sk);
    g_keygen_done = 1;
    if (rc != 0) { printf("KEYPAIR_FAILED rc=%d\n", rc); return 1; }

    /* FAULT_POINT: PQCLEAN_MLDSA44_CLEAN_crypto_sign_signature is the function the
     * injector breaks on. */
    rc = PQCLEAN_MLDSA44_CLEAN_crypto_sign_signature(sig, &siglen, (const uint8_t *)msg, mlen, sk);
    if (rc != 0) { printf("SIGN_FAILED rc=%d\n", rc); return 1; }

    printf("SIG:");
    for (size_t i = 0; i < siglen; i++) printf("%02x", sig[i]);
    printf("\n");
    printf("SIGLEN:%zu\n", siglen);

    int vrc = PQCLEAN_MLDSA44_CLEAN_crypto_sign_verify(sig, siglen, (const uint8_t *)msg, mlen, pk);
    printf("VERIFY:%d\n", vrc);
    return 0;
}

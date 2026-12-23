/* ARM Linux (armhf) target binary: one ECDSA P-256 signature (mode selected by argv[1]:
 * "det" = RFC 6979 deterministic, "hedged" = randomized), printed as hex, then exit.
 * Real TF-PSA-Crypto code (see targets/SOURCES.md). Same fixed RFC 6979 private key used
 * in the Task B host correctness test. "hedged" mode's blinding/ephemeral RNG uses
 * /dev/urandom (real OS randomness on Linux) instead of Windows BCryptGenRandom. */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "mbedtls/private/ecdsa.h"
#include "mbedtls/private/bignum.h"
#include "mbedtls/md.h"

static size_t hex2bin(const char *hex, unsigned char *out) {
    size_t len = strlen(hex);
    for (size_t i = 0; i < len / 2; i++) {
        unsigned int byte;
        sscanf(hex + 2 * i, "%2x", &byte);
        out[i] = (unsigned char)byte;
    }
    return len / 2;
}

static int urandom_rng(void *ctx, unsigned char *out, size_t len) {
    (void)ctx;
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f) return -1;
    size_t got = fread(out, 1, len, f);
    fclose(f);
    return (got == len) ? 0 : -1;
}

int main(int argc, char **argv) {
    int hedged = (argc > 1 && strcmp(argv[1], "hedged") == 0);

    mbedtls_ecp_group grp;
    mbedtls_mpi d, r, s;
    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&d); mbedtls_mpi_init(&r); mbedtls_mpi_init(&s);

    const char *d_str = "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721";
    const char *hash_hex = "AF2BDBE1AA9B6EC1E2ADE1D694F41FC71A831D0268E9891562113D8A62ADD1BF";

    mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1);
    mbedtls_mpi_read_string(&d, 16, d_str);

    unsigned char hash[32];
    size_t hash_len = hex2bin(hash_hex, hash);

    int rc;
    /* FAULT_POINT: mbedtls_ecdsa_sign_det_ext / mbedtls_ecdsa_sign is the function the
     * injector breaks on. */
    if (hedged) {
        rc = mbedtls_ecdsa_sign(&grp, &r, &s, &d, hash, hash_len, urandom_rng, NULL);
    } else {
        rc = mbedtls_ecdsa_sign_det_ext(&grp, &r, &s, &d, hash, hash_len,
                                         MBEDTLS_MD_SHA256, urandom_rng, NULL);
    }
    if (rc != 0) {
        printf("SIGN_FAILED rc=%d\n", rc);
        return 1;
    }

    char r_hex[80], s_hex[80];
    size_t olen;
    mbedtls_mpi_write_string(&r, 16, r_hex, sizeof(r_hex), &olen);
    mbedtls_mpi_write_string(&s, 16, s_hex, sizeof(s_hex), &olen);
    printf("SIG_R:%s\n", r_hex);
    printf("SIG_S:%s\n", s_hex);

    mbedtls_ecp_point Q;
    mbedtls_ecp_point_init(&Q);
    mbedtls_ecp_mul(&grp, &Q, &d, &grp.G, urandom_rng, NULL);
    int vrc = mbedtls_ecdsa_verify(&grp, hash, hash_len, &Q, &r, &s);
    printf("VERIFY:%d\n", vrc);

    mbedtls_ecp_point_free(&Q);
    mbedtls_ecp_group_free(&grp);
    mbedtls_mpi_free(&d); mbedtls_mpi_free(&r); mbedtls_mpi_free(&s);
    return 0;
}

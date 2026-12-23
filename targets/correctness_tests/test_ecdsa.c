/* Host-side correctness test for TF-PSA-Crypto's (mbedTLS's crypto submodule, commit
 * 146811368f4f4bc754964def303b5775ab5eed42, pinned by mbedTLS commit
 * 597f3930559bc7826fec0452b39cbabf7e73ccc1) real deterministic ECDSA P-256 signer
 * (RFC 6979), mbedtls_ecdsa_sign_det_ext(). The hex strings below are copied verbatim
 * from this exact clone's own test suite file
 * tools/vendor/tf-psa-crypto/tests/suites/test_suite_ecdsa.data, line 143
 * (ecdsa_det_test_vectors, MBEDTLS_ECP_DP_SECP256R1, MBEDTLS_MD_SHA256 case), which is
 * itself RFC 6979 Appendix A.2.5's P-256/SHA-256 test vector. */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "mbedtls/private/ecdsa.h"
#include "mbedtls/private/bignum.h"
#include "mbedtls/md.h"

/* mbedtls_ecdsa_sign_det_ext requires a non-NULL f_rng_blind for its scalar-blinding
 * side-channel countermeasure. The deterministic nonce itself (RFC 6979, via HMAC_DRBG
 * seeded from the private key and message hash) is unaffected by this blinding
 * randomness, so the final (r, s) must match the KAT regardless of what this RNG
 * returns; a simple stdlib RNG is sufficient and does not affect correctness. */
static int test_rng(void *ctx, unsigned char *out, size_t len) {
    (void)ctx;
    for (size_t i = 0; i < len; i++) out[i] = (unsigned char)rand();
    return 0;
}

static size_t hex2bin(const char *hex, unsigned char *out) {
    size_t len = strlen(hex);
    for (size_t i = 0; i < len / 2; i++) {
        unsigned int byte;
        sscanf(hex + 2 * i, "%2x", &byte);
        out[i] = (unsigned char)byte;
    }
    return len / 2;
}

int main(void) {
    mbedtls_ecp_group grp;
    mbedtls_mpi d, r, s, r_check, s_check;
    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&d); mbedtls_mpi_init(&r); mbedtls_mpi_init(&s);
    mbedtls_mpi_init(&r_check); mbedtls_mpi_init(&s_check);

    const char *d_str = "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721";
    const char *hash_hex = "AF2BDBE1AA9B6EC1E2ADE1D694F41FC71A831D0268E9891562113D8A62ADD1BF";
    const char *r_str = "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716";
    const char *s_str = "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8";

    unsigned char hash[32];
    size_t hash_len;

    int rc;
    rc = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1);
    printf("group_load rc=%d\n", rc);
    rc = mbedtls_mpi_read_string(&d, 16, d_str);
    printf("read d rc=%d\n", rc);
    rc = mbedtls_mpi_read_string(&r_check, 16, r_str);
    printf("read r_check rc=%d\n", rc);
    rc = mbedtls_mpi_read_string(&s_check, 16, s_str);
    printf("read s_check rc=%d\n", rc);

    hash_len = hex2bin(hash_hex, hash);

    const mbedtls_md_info_t *mi = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    printf("md_info=%p\n", (void*)mi);
    rc = mbedtls_ecdsa_sign_det_ext(&grp, &r, &s, &d, hash, hash_len,
                                     MBEDTLS_MD_SHA256, test_rng, NULL);
    printf("sign_det rc=%d\n", rc);

    char r_got[80], s_got[80];
    size_t olen;
    mbedtls_mpi_write_string(&r, 16, r_got, sizeof(r_got), &olen);
    mbedtls_mpi_write_string(&s, 16, s_got, sizeof(s_got), &olen);
    printf("r got: %s\n", r_got);
    printf("r exp: %s\n", r_str);
    printf("s got: %s\n", s_got);
    printf("s exp: %s\n", s_str);

    int ok = (mbedtls_mpi_cmp_mpi(&r, &r_check) == 0) &&
             (mbedtls_mpi_cmp_mpi(&s, &s_check) == 0);
    printf(ok ? "PASS: real TF-PSA-Crypto ECDSA P-256 det-sign matches RFC 6979 vector\n"
              : "FAIL\n");

    /* Hedged (randomized-nonce) ECDSA: mbedtls_ecdsa_sign() has no fixed KAT to compare
     * against (the nonce is random by design), so correctness is checked the standard
     * way: sign, then verify the signature against the public key Q = d*G, using the
     * real TF-PSA-Crypto mbedtls_ecdsa_verify(). */
    mbedtls_mpi r2, s2;
    mbedtls_ecp_point Q;
    mbedtls_mpi_init(&r2); mbedtls_mpi_init(&s2);
    mbedtls_ecp_point_init(&Q);

    rc = mbedtls_ecp_mul(&grp, &Q, &d, &grp.G, test_rng, NULL);
    printf("\nderive Q rc=%d\n", rc);

    rc = mbedtls_ecdsa_sign(&grp, &r2, &s2, &d, hash, hash_len, test_rng, NULL);
    printf("hedged sign rc=%d\n", rc);

    rc = mbedtls_ecdsa_verify(&grp, hash, hash_len, &Q, &r2, &s2);
    printf("hedged verify rc=%d (0 = valid signature)\n", rc);
    int hedged_ok = (rc == 0);
    printf(hedged_ok
           ? "PASS: real TF-PSA-Crypto ECDSA P-256 hedged sign+verify round-trips correctly\n"
           : "FAIL\n");

    mbedtls_ecp_point_free(&Q);
    mbedtls_mpi_free(&r2); mbedtls_mpi_free(&s2);

    mbedtls_ecp_group_free(&grp);
    mbedtls_mpi_free(&d); mbedtls_mpi_free(&r); mbedtls_mpi_free(&s);
    mbedtls_mpi_free(&r_check); mbedtls_mpi_free(&s_check);
    return (ok && hedged_ok) ? 0 : 1;
}

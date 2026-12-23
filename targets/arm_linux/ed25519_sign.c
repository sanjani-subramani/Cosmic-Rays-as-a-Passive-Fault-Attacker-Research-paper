/* ARM Linux (armhf) target binary: one Ed25519 signature, printed as hex, then exit.
 * Real libsodium ref10 code (see targets/SOURCES.md), same fixed RFC 8032 TEST 1
 * seed/pubkey used in the Phase 2 Task B host correctness test, so the no-fault
 * baseline signature printed by this binary is known-good (verified in Task B). */
#include <stdio.h>
#include <string.h>
#include "sodium.h"

int main(void) {
    static const unsigned char seed[32] = {
        0x9d,0x61,0xb1,0x9d,0xef,0xfd,0x5a,0x60,0xba,0x84,0x4a,0xf4,0x92,0xec,0x2c,0xc4,
        0x44,0x49,0xc5,0x69,0x7b,0x32,0x69,0x19,0x70,0x3b,0xac,0x03,0x1c,0xae,0x7f,0x60,
    };
    static const unsigned char pk[32] = {
        0xd7,0x5a,0x98,0x01,0x82,0xb1,0x0a,0xb7,0xd5,0x4b,0xfe,0xd3,0xc9,0x64,0x07,0x3a,
        0x0e,0xe1,0x72,0xf3,0xda,0xa6,0x23,0x25,0xaf,0x02,0x1a,0x68,0xf7,0x07,0x51,0x1a,
    };
    unsigned char sk[64];
    memcpy(sk, seed, 32);
    memcpy(sk + 32, pk, 32);

    unsigned char sig[64];
    unsigned long long siglen;
    const unsigned char *msg = (const unsigned char *)"";

    /* FAULT_POINT: crypto_sign_detached is the function the injector breaks on. */
    int rc = crypto_sign_detached(sig, &siglen, msg, 0, sk);
    if (rc != 0) {
        printf("SIGN_FAILED rc=%d\n", rc);
        return 1;
    }

    printf("SIG:");
    for (int i = 0; i < 64; i++) printf("%02x", sig[i]);
    printf("\n");

    int vrc = crypto_sign_verify_detached(sig, msg, 0, pk);
    printf("VERIFY:%d\n", vrc);
    return 0;
}

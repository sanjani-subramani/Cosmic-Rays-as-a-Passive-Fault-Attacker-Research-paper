/* Link-time-only shims for this minimal native correctness test.
 * Not part of the Ed25519 signing logic itself (that is all real libsodium code).
 * These exist only because keypair.c/utils.c are linked in as whole translation units
 * and reference randombytes_buf()/sodium_misuse() even though our test never calls
 * crypto_sign_ed25519_keypair() or sodium_malloc()/sodium_free() (we sign with a fixed,
 * known test-vector secret key instead of generating one). Neither function is exercised
 * at runtime by this test; they exist solely to satisfy the linker. */
#include <stdlib.h>

void randombytes_buf(void *buf, const size_t size) {
    abort(); /* never called by this test */
}

void sodium_misuse(void) {
    abort();
}

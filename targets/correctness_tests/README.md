# Correctness tests (Phase 2 Task B)

These prove that the real, cited upstream crypto source (see `../SOURCES.md`) compiles and
produces correct signatures on this machine, natively (host x86-64), before any fault
injection is attempted. They are not part of the Cortex-M/Unicorn fault-injection harness
itself (see `../../harness/`); they are the one-time "does this code actually work"
check for each of the three new signing targets.

All three vendor libraries (mbedTLS/TF-PSA-Crypto, libsodium, PQClean) are cloned into
`tools/vendor/` at the commits recorded in `../SOURCES.md`. That directory is not committed
(`tools/` is in `.gitignore`); clone it fresh with the commands in `SOURCES.md` before
rebuilding these.

All three were built with `ziglang` (installed via `requirements.txt`, same ARM-toolchain
substitute used in Phase 1) acting as a native x86-64 C compiler, run from the repo root with
the Python venv active.

## Ed25519 (libsodium ref10)

```
LS=tools/vendor/libsodium/src/libsodium
python -m ziglang cc -O1 -w \
  -I$LS/include -I$LS/include/sodium \
  targets/correctness_tests/test_ed25519.c \
  targets/correctness_tests/ed25519_linkshim.c \
  $LS/crypto_sign/crypto_sign.c \
  $LS/crypto_sign/ed25519/sign_ed25519.c \
  $LS/crypto_sign/ed25519/ref10/*.c \
  $LS/crypto_core/ed25519/ref10/ed25519_ref10.c \
  $LS/crypto_hash/sha512/hash_sha512.c \
  $LS/crypto_hash/sha512/cp/hash_sha512_cp.c \
  $LS/crypto_verify/verify.c \
  $LS/sodium/utils.c $LS/sodium/version.c \
  -o test_ed25519.exe
```

Note: `src/libsodium/include/sodium/version.h` must exist (libsodium normally generates it
from `version.h.in` via `./autogen.sh`/`./configure`, which this project does not run). Create
it once with `SODIUM_VERSION_STRING "1.0.24"`, `SODIUM_LIBRARY_VERSION_MAJOR 26`,
`SODIUM_LIBRARY_VERSION_MINOR 2` substituted in (see `SOURCES.md`).

Expected output ends with `PASS: real libsodium ref10 Ed25519 matches RFC 8032 TEST 1`.

## ECDSA P-256 (TF-PSA-Crypto)

```
TF=tools/vendor/tf-psa-crypto
python -m ziglang cc -O1 -w -DMBEDTLS_ALLOW_PRIVATE_ACCESS \
  -I$TF/include -I$TF/drivers/builtin/include -I$TF/drivers/builtin/src \
  -I$TF/core -I$TF/utilities -I$TF/platform -I$TF/extras \
  targets/correctness_tests/test_ecdsa.c \
  $TF/drivers/builtin/src/ecdsa.c $TF/drivers/builtin/src/ecp.c \
  $TF/drivers/builtin/src/ecp_curves.c $TF/drivers/builtin/src/bignum.c \
  $TF/drivers/builtin/src/bignum_core.c $TF/drivers/builtin/src/bignum_mod.c \
  $TF/drivers/builtin/src/bignum_mod_raw.c $TF/drivers/builtin/src/sha256.c \
  $TF/drivers/builtin/src/sha1.c $TF/drivers/builtin/src/sha512.c \
  $TF/drivers/builtin/src/md5.c $TF/drivers/builtin/src/ripemd160.c \
  $TF/drivers/builtin/src/sha3.c $TF/drivers/builtin/src/psa_util_internal.c \
  $TF/drivers/builtin/src/hmac_drbg.c $TF/platform/platform_util.c \
  $TF/utilities/constant_time.c $TF/extras/md.c \
  $TF/utilities/asn1parse.c $TF/utilities/asn1write.c \
  -lbcrypt \
  -o test_ecdsa.exe
```

`tools/vendor/tf-psa-crypto` must be the submodule pinned by the mbedTLS commit, not its own
`main` (see `SOURCES.md` for the fetch/checkout commands). The SHA1/SHA512/MD5/RIPEMD160/SHA3
files are pulled in only because this build's generic `md.c` dispatch table references all
algorithms unconditionally; only SHA-256 is actually exercised. `-lbcrypt` is needed because
`platform_util.c`'s entropy function calls Windows `BCryptGenRandom` (unused by our
deterministic/blinded test paths, but still linked).

Expected output ends with both
`PASS: real TF-PSA-Crypto ECDSA P-256 det-sign matches RFC 6979 vector` and
`PASS: real TF-PSA-Crypto ECDSA P-256 hedged sign+verify round-trips correctly`.

## ML-DSA-44 (PQClean clean)

```
MD=tools/vendor/PQClean/crypto_sign/ml-dsa-44/clean
CM=tools/vendor/PQClean/common
python -m ziglang cc -O1 -w \
  -I$MD -I$CM \
  targets/correctness_tests/test_mldsa.c \
  $MD/*.c \
  $CM/fips202.c $CM/sha2.c \
  -lbcrypt \
  -o test_mldsa.exe
```

Expected output ends with both
`PASS: real PQClean ML-DSA-44 hedged keypair/sign/verify round-trips, tamper rejected` and
`PASS: real PQClean ML-DSA-44 deterministic(rnd=0) keypair/sign/verify round-trips, tamper rejected`.

## What these do NOT yet establish

Same caveat as Phase 1's RSA positive control: these are host-native (x86-64) builds, not
yet the Cortex-M/Unicorn bare-metal builds that the fault-injection harness needs. Porting
each of these three real libraries to bare-metal Cortex-M is substantially harder than the
Phase 1 toy RSA-CRT signer (which was a small custom function with no library or libc
dependency by design): all three depend on a non-trivial subset of their own internals
(bignum, SHA variants, ASN.1, SHAKE/FIPS202) that assume a hosted C runtime. That porting
work is tracked as a Phase 2 task-in-progress, not done here; see
`docs/notes/phase2_summary.md` for current status.

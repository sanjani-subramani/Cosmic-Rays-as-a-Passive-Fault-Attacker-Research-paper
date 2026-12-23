#!/bin/bash
# Cross-compiles the three Task C ARM Linux (armhf) target binaries used by
# harness/qemu_inject.py. Must run under WSL/Linux (needs
# arm-linux-gnueabihf-gcc; see docs/notes/harness_design.md for install).
#
# Usage (from the repo root, inside WSL):
#   bash targets/arm_linux/build.sh
#
# Requires the same vendor source clones as targets/correctness_tests/ (see
# targets/SOURCES.md for exact repo URLs and pinned commits):
#   tools/vendor/libsodium
#   tools/vendor/tf-psa-crypto
#   tools/vendor/PQClean
set -e
cd "$(dirname "$0")/../.."   # repo root

LS=tools/vendor/libsodium/src/libsodium
TF=tools/vendor/tf-psa-crypto
MD=tools/vendor/PQClean/crypto_sign/ml-dsa-44/clean
CM=tools/vendor/PQClean/common

mkdir -p tools/arm_bin

echo "=== ed25519_sign ==="
arm-linux-gnueabihf-gcc -static -O1 -w \
  -I$LS/include -I$LS/include/sodium \
  targets/arm_linux/ed25519_sign.c \
  targets/correctness_tests/ed25519_linkshim.c \
  $LS/crypto_sign/crypto_sign.c \
  $LS/crypto_sign/ed25519/sign_ed25519.c \
  $LS/crypto_sign/ed25519/ref10/*.c \
  $LS/crypto_core/ed25519/ref10/ed25519_ref10.c \
  $LS/crypto_hash/sha512/hash_sha512.c \
  $LS/crypto_hash/sha512/cp/hash_sha512_cp.c \
  $LS/crypto_verify/verify.c \
  $LS/sodium/utils.c $LS/sodium/version.c \
  -o tools/arm_bin/ed25519_sign
file tools/arm_bin/ed25519_sign

echo "=== ecdsa_sign ==="
arm-linux-gnueabihf-gcc -static -O1 -w -DMBEDTLS_ALLOW_PRIVATE_ACCESS \
  -I$TF/include -I$TF/drivers/builtin/include -I$TF/drivers/builtin/src \
  -I$TF/core -I$TF/utilities -I$TF/platform -I$TF/extras \
  targets/arm_linux/ecdsa_sign.c \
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
  -o tools/arm_bin/ecdsa_sign
file tools/arm_bin/ecdsa_sign

echo "=== mldsa_sign ==="
arm-linux-gnueabihf-gcc -static -O1 -w \
  -I$MD -I$CM \
  targets/arm_linux/mldsa_sign.c \
  $MD/*.c \
  $CM/fips202.c $CM/sha2.c \
  -o tools/arm_bin/mldsa_sign
file tools/arm_bin/mldsa_sign

echo "All three ARM targets built under tools/arm_bin/"

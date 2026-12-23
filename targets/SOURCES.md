# Signing target sources (Phase 2 Task B)

Real, published implementations only. Nothing in `targets/*.c` for ECDSA/Ed25519/ML-DSA is
written from scratch the way the Phase 1 toy RSA-CRT signer was (`targets/rsa_crt_sign.c`,
explicitly a scope-reduced original implementation, documented as such). Each algorithm here
is taken from a real upstream project, cloned at an exact commit, not modified in its crypto
logic (only extracted/adapted for a bare-metal Cortex-M build, same approach as Phase 1's
RSA signer: no OS, no libc division helpers where avoidable, loaded into Unicorn as raw
machine code).

Vendor clones live in `tools/vendor/` which is covered by the existing `tools/` entry in
`.gitignore` — they are NOT committed to the repo (upstream licenses do not get vendored into
this repository's git history; anyone reproducing this clones them fresh using the commands
below, which is also how reproducibility is achieved without re-publishing someone else's
code).

## 1. ECDSA P-256 — Mbed TLS / TF-PSA-Crypto

Mbed TLS 4.x moved all of its actual crypto implementation (including ECDSA) out of the
main `mbedtls` repo into a separate submodule, `TF-PSA-Crypto`. This was discovered only
after first writing this section pointing at `library/ecdsa.c`, which **does not exist**
in this version — correcting that discovery here rather than leaving the wrong path in
place.

- Mbed TLS repo: https://github.com/Mbed-TLS/mbedtls.git, commit
  `597f3930559bc7826fec0452b39cbabf7e73ccc1` (cloned 2026-12-23, `--depth 1` of `main`),
  version string `MBEDTLS_VERSION_STRING "4.3.0"`.
- Actual crypto submodule: https://github.com/Mbed-TLS/TF-PSA-Crypto.git. Mbed TLS
  597f393's own tree pins this submodule at commit
  `146811368f4f4bc754964def303b5775ab5eed42` (per `git ls-tree HEAD tf-psa-crypto` on the
  mbedtls clone) — that exact pinned commit was fetched and checked out, not the
  submodule's own `main` branch, so the version actually used matches what the pinned
  mbedtls commit expects.
- License: Apache-2.0 (upstream `LICENSE` file).
- What we use: `drivers/builtin/src/ecdsa.c` (`mbedtls_ecdsa_sign` for hedged/randomized
  signing, `mbedtls_ecdsa_sign_det_ext` for RFC 6979 deterministic signing),
  `drivers/builtin/src/ecp.c` + `ecp_curves.c` (curve arithmetic, `MBEDTLS_ECP_DP_SECP256R1`
  for NIST P-256), `drivers/builtin/src/bignum*.c` (big-number arithmetic),
  `drivers/builtin/src/hmac_drbg.c` (RFC 6979 nonce derivation), `drivers/builtin/src/sha256.c`
  (+ sha1/sha512/md5/ripemd160/sha3, pulled in only because the generic `md.c` dispatch
  table references all algorithms unconditionally in this build), `extras/md.c`,
  `utilities/asn1write.c`/`asn1parse.c`, `utilities/constant_time.c`, `platform/platform_util.c`.
- **Private API note**: `ecdsa.c`/`bignum.c`/etc. are under `mbedtls/private/` headers and
  only expose their declarations when `MBEDTLS_ALLOW_PRIVATE_ACCESS` is defined before
  including them — this is exactly how Mbed TLS's own internal library code and its own
  test suite (`tests/suites/test_suite_ecdsa.function`) use these same functions, so this is
  not a workaround; it is the documented way to reach the classic (non-PSA) ECDSA API in
  this version. The *stable, public* API in 4.x is the PSA Crypto API
  (`psa_sign_hash`/`psa_sign_message` with `PSA_ALG_ECDSA`/`PSA_ALG_DETERMINISTIC_ECDSA`);
  we use the private classic API instead because it is more directly comparable in shape to
  the Ed25519/ML-DSA call paths used elsewhere in this project and avoids needing the full
  PSA driver-dispatch/init machinery for a single-algorithm research harness. This is a
  documented choice, not a hidden one.
- Host correctness proof (`targets/correctness_tests/test_ecdsa.c`, native x86-64 build via
  `ziglang cc`): deterministic signing verified byte-for-byte against the RFC 6979 Appendix
  A.2.5 P-256/SHA-256 test vector, copied verbatim from this exact clone's own
  `tests/suites/test_suite_ecdsa.data` (line 143, `ecdsa_det_test_vectors` /
  `MBEDTLS_ECP_DP_SECP256R1` / `MBEDTLS_MD_SHA256` case) to avoid transcription error — PASS.
  Hedged signing verified by sign-then-verify round trip against the derived public key
  `Q = d*G`, using the library's own real `mbedtls_ecdsa_verify()` — PASS.

## 2. Ed25519 — libsodium (ref10)

- Repo: https://github.com/jedisct1/libsodium.git
- Clone command: `git clone --depth 1 https://github.com/jedisct1/libsodium.git`
- Commit: `0057d1cf87ef9249f609819e87d721abf12a438a` (cloned 2026-12-23)
- Version string in source: `SODIUM_VERSION_STRING "1.0.24"` (`configure.ac`,
  `builds/msvc/version.h`)
- License: ISC (upstream `LICENSE` file)
- What we use: `src/libsodium/crypto_sign/ed25519/ref10/` — the reference ("ref10") Ed25519
  implementation (deterministic nonce per RFC 8032 by default; libsodium's ref10 does not
  ship a "hedged" variant upstream — noted as a deviation below), plus
  `src/libsodium/crypto_hash/sha512/` for SHA-512.
- Host correctness proof (`targets/correctness_tests/test_ed25519.c`, native x86-64 build via
  `ziglang cc`): signature verified byte-for-byte against the RFC 8032 §7.1 TEST 1 vector
  (empty message), with the seed/pubkey/signature bytes copied directly from this exact
  clone's own regression test `test/default/sign.c` (`test_data[0]`) as byte arrays rather
  than retyped hex, after an earlier hand-typed hex transcription of the same vector was
  found to drop a byte and was discarded — PASS.

## 3. ML-DSA-44 — PQClean

- Repo: https://github.com/PQClean/PQClean.git
- Clone command: `git clone --depth 1 https://github.com/PQClean/PQClean.git`
- Commit: `0586a824fc0d49df0b6b6e9179d8d15d06d0974f` (cloned 2026-12-23)
- License: varies by scheme subdirectory (CC0/Apache-2.0/MIT per PQClean's own `LICENSE`
  files); the ML-DSA (Dilithium) "clean" C reference implementation subtree used here is under
  PQClean's `crypto_sign/ml-dsa-44/clean/`.
- What we use: `crypto_sign/ml-dsa-44/clean/` — the portable ("clean", no architecture-specific
  intrinsics) reference C implementation of ML-DSA-44 (FIPS 204 parameter set), plus
  `common/fips202.c` (SHAKE) and `common/sha2.c`.
- **Deterministic vs. hedged, corrected after inspection**: PQClean's reference
  `crypto_sign_signature()` unconditionally draws `RNDBYTES` of fresh randomness via
  `randombytes()` for the per-signature `rnd` value — it does not itself expose a
  "deterministic" build option. FIPS 204 §5.1 explicitly permits setting that `rnd` to the
  all-zero string for deterministic signing; this is the standard-documented deterministic
  variant, not an invented one. To exercise it here, our test harness supplies its own
  `randombytes()` (PQClean is designed to be linked against a caller-supplied
  `common/randombytes.h` implementation, not a bundled one) that returns all-zero bytes when
  a `g_deterministic` flag is set, and real OS randomness (`BCryptGenRandom`) otherwise.
- **No bundled KAT**: PQClean does not check NIST KAT `.rsp` answer files into this
  repository (they are produced separately via its deterministic KAT-RNG test harness,
  `test/crypto_sign/nistkat.c`, not present as data files here). Correctness is therefore
  checked the way PQClean's own duplicate-consistency tests do: generate a real keypair with
  the real code, sign with the real code, verify with the real code's own verifier, and
  confirm a tampered signature byte is rejected — for both the hedged and the
  deterministic(rnd=0) path.
- Host correctness proof (`targets/correctness_tests/test_mldsa.c`, native x86-64 build via
  `ziglang cc`): hedged keypair/sign/verify round-trips and rejects a tampered signature —
  PASS. Deterministic(rnd=0) keypair/sign/verify round-trips and rejects a tampered
  signature — PASS.

## Honesty notes / deviations (per the project's real-data-only rule)

- **Hedged Ed25519**: RFC 8032 / libsodium's ref10 Ed25519 is deterministic-only in this
  upstream version; there is no upstream "hedged" Ed25519 signing mode to point to here. If a
  hedged-nonce Ed25519 variant is needed for comparison, it will be implemented by XOR-ing in
  fresh randomness before the deterministic nonce derivation (a documented, published technique,
  e.g. as discussed in RFC 8032 §5.1.6 note on nonce generation flexibility) and flagged clearly
  as "libsodium ref10 + added randomization", never presented as an unmodified upstream mode.
- **Cross-compiling full libraries to bare-metal Cortex-M**: Mbed TLS/TF-PSA-Crypto,
  libsodium, and PQClean are all designed to build with a libc (malloc, memcpy, string.h,
  etc.) and, for TF-PSA-Crypto, a large bignum/ASN.1/PSA abstraction layer. Phase 1's RSA-CRT
  signer avoided this entirely by being a small custom function with no library dependencies.
  **Status as actually completed**: part (a), host-native (x86-64, via `ziglang cc`)
  correctness proofs against real test data for all three algorithms, is done — see
  `targets/correctness_tests/` and the "Host correctness proof" notes above (all PASS).
  Part (b), porting each to a bare-metal Cortex-M build loadable into Unicorn, was not
  attempted in this pass: each of the three pulled in substantially more real upstream
  source than Phase 1's toy signer even just to build natively (for example ECDSA P-256
  needed TF-PSA-Crypto's bignum, ECP, HMAC-DRBG, ASN.1, and five hash-algorithm
  implementations, because of how its generic hash dispatch table is built), and porting
  that to freestanding Cortex-M (no libc, no OS entropy call) is a substantially larger task
  than Phase 1's. This is reported here as a limitation, not worked around by fabricating a
  result: see `docs/notes/phase2_summary.md` for current status and what remains.

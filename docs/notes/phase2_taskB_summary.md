# Phase 2 Task B summary: signing targets

## What was done

Added three real, cited, upstream cryptographic implementations as candidate signing
targets, per the hard rule of using real libraries (not hand-written crypto) for these
algorithms:

| Algorithm | Upstream | Exact commit | Correctness check | Result |
|---|---|---|---|---|
| ECDSA P-256 | Mbed TLS / TF-PSA-Crypto | mbedtls `597f393...`, tf-psa-crypto `1468113...` (submodule pin, not its own `main`) | RFC 6979 Appendix A.2.5 KAT (deterministic) + sign/verify round-trip (hedged) | PASS (both) |
| Ed25519 | libsodium (ref10) | `0057d1c...` | RFC 8032 §7.1 TEST 1, bytes copied from the clone's own regression test | PASS |
| ML-DSA-44 | PQClean (clean) | `0586a82...` | keypair/sign/verify round-trip + tamper rejection (no bundled KAT available) | PASS (hedged and deterministic(rnd=0)) |

Full provenance (clone commands, exact commit hashes, license, which files, what
deviations and why) is in `targets/SOURCES.md`. The three correctness-test programs
themselves, with exact reproduce build commands, are in `targets/correctness_tests/`.

All three checks ran as **native host (x86-64) builds**, compiled with `ziglang cc`
(the same ARM-toolchain substitute used in Phase 1), against the real cloned upstream
source — not reimplemented, not approximated.

## Corrections made along the way (reported, not hidden)

- Initially wrote `targets/SOURCES.md` pointing at Mbed TLS's `library/ecdsa.c`. That file
  does not exist in the cloned version (4.3.0): Mbed TLS 4.x moved all crypto
  implementation into a separate `TF-PSA-Crypto` submodule. Found this by trying to locate
  the file, corrected the source reference and re-cloned the actual submodule at its pinned
  commit.
- Hand-typed the RFC 8032 Ed25519 test vector from memory once; it was wrong (a missing
  byte, caught by the test failing). Rather than trying to fetch the RFC text (two
  web-fetch attempts both returned unreliable/self-inconsistent hex, which I flagged and
  discarded), I found and used the exact same test vector already present, as byte arrays,
  in libsodium's own regression test file — the correct fix was to not retype the number by
  hand at all.
- mbedTLS's `mbedtls_ecdsa_sign_det_ext` requires a non-NULL RNG for an internal blinding
  countermeasure even in "deterministic" mode (the nonce itself stays deterministic); this
  wasn't deterministic-sign detail I'd assumed, found from reading the library's own doc
  comment after the first call failed.
- PQClean's reference ML-DSA-44 signer always draws fresh randomness for `rnd`; FIPS 204
  permits an all-zero `rnd` as the documented deterministic variant, so the test supplies
  its own `randombytes()` that does that when asked, clearly logged as a documented
  substitution in `SOURCES.md`, not an invented one.

## Not done in this pass (explicit limitation)

Bare-metal Cortex-M builds (loadable into the Unicorn fault-injection harness) of all
three were **not** attempted yet. Phase 1's RSA-CRT signer was a small custom function
with zero library dependencies, so porting it to Cortex-M/Unicorn was straightforward.
These three real libraries are not: even just building ECDSA P-256 natively required
pulling in Mbed TLS's bignum, elliptic-curve, HMAC-DRBG, ASN.1, and (because of how its
generic hash-dispatch table is built) five separate hash-algorithm implementations.
Porting that dependency set to freestanding Cortex-M (no libc, no OS entropy call, no
dynamic dispatch machinery) is a substantially larger task than anything attempted in
Phase 1, and was not done here. This is reported as a limitation rather than worked
around by faking a result. The fault-injection campaigns in Task C will need either (a)
this bare-metal porting work to be done first for each algorithm, or (b) an explicitly
scoped-down decision — same spirit as Phase 1's toy RSA modulus — for which parts of each
algorithm actually need to run inside Unicorn versus which can stay as native-host
builds with the fault model applied at the register/memory level still inside Unicorn
once the minimal call path is isolated.

## No manual action needed from the user for this task

Everything here was obtained from public git repositories (no registration/account
needed): Mbed TLS, TF-PSA-Crypto, libsodium, PQClean. All cloned, pinned, and recorded
with exact commit hashes in `targets/SOURCES.md`.

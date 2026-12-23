# ARM Linux (armhf) fault-injection targets (Task C)

Three small programs, each performing one real signature (and a real
self-verify) with the library code cited in `targets/SOURCES.md`, built as
32-bit ARM Linux ELF binaries for use with `harness/qemu_inject.py`. See
`docs/notes/harness_design.md` for why ARM Linux user-mode (not bare-metal
Cortex-M) is used in this task, and `docs/notes/fault_model.md` for the
fault model the harness applies to these binaries.

| Source | Algorithm | Modes | Breakpoint symbol(s) |
|---|---|---|---|
| `ed25519_sign.c` | Ed25519 (libsodium ref10) | deterministic only | `crypto_sign_detached` |
| `ecdsa_sign.c` | ECDSA P-256 (TF-PSA-Crypto) | `det` (RFC 6979) / `hedged` (argv) | `mbedtls_ecdsa_sign_det_ext` / `mbedtls_ecdsa_sign` |
| `mldsa_sign.c` | ML-DSA-44 (PQClean clean) | `det` (FIPS 204 rnd=0) / `hedged` (argv) | `PQCLEAN_MLDSA44_CLEAN_crypto_sign_signature` |

Build (inside WSL/Ubuntu, from the repo root):

```
bash targets/arm_linux/build.sh
```

Requires `arm-linux-gnueabihf-gcc` (`sudo apt install gcc-arm-linux-gnueabihf`)
and the vendor source clones already used by `targets/correctness_tests/`
(same pinned commits, see `targets/SOURCES.md`).

Run directly (no fault), to confirm correctness, with `qemu-arm` (also from
`apt install qemu-user`):

```
qemu-arm tools/arm_bin/ed25519_sign
qemu-arm tools/arm_bin/ecdsa_sign det
qemu-arm tools/arm_bin/ecdsa_sign hedged
qemu-arm tools/arm_bin/mldsa_sign det
qemu-arm tools/arm_bin/mldsa_sign hedged
```

Each prints its signature and a `VERIFY:0` line if the real library's own
verify function accepted it. Deterministic modes' signatures are
byte-identical to the test vectors already checked on x86-64 in
`targets/correctness_tests/` (RFC 8032 TEST 1 for Ed25519, RFC 6979 Appendix
A.2.5 for ECDSA); confirmed identical when re-run here under `qemu-arm`.

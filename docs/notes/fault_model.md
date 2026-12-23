# Phase 2 Task C2 — fault model

## Fault type: single-event upset (SEU), one bit, once per run

A cosmic ray strike (or other ionizing-radiation event) depositing enough
charge in a CPU register's storage cell flips exactly one bit of that
register's value. This project models that as: **exactly one bit, in
exactly one general-purpose register, flipped exactly once, during one
signing operation.** No multi-bit upsets, no repeated upsets in the same
run, no faults in instruction memory (the code itself) — this matches the
single-bit-per-event assumption used for the Phase 1 RSA-CRT/Bellcore attack
and is the standard simplifying assumption in the SEU literature this
project cites (e.g. Ladbury 2013's upset rate is a per-bit, per-day rate,
implicitly treating upsets as independent single-bit events).

## Where: general-purpose registers r0–r12, sp, lr

The fault lands on one of ARM's 15 directly-nameable general-purpose/stack/
link registers (`r0`–`r12`, `sp`, `lr`), chosen uniformly at random per
trial. `pc` is excluded (flipping the program counter does not model an SEU
in a data-holding register; it models a jump to a near-random address,
which is a different, less physically-meaningful fault for this purpose).

This is a deliberately **broad, implementation-agnostic** choice: register
use differs between the three target functions (argument-passing registers
per AAPCS at function entry vs. live intermediate values later in the
function body), and no attempt is made here to pre-identify "the" register
that holds the private key or nonce at every instant — the private key and
any derived secret material (nonces, intermediate scalars) pass through
general-purpose registers at many points during signing, so a uniform
sample over all of them is a defensible, reproducible stand-in for "the SEU
could have hit the register the CPU happened to be using for secret-derived
data at that moment," without requiring a separate hand-verified memory map
for each of three different cryptographic codebases.

**What this does *not* cover, stated honestly:** a fault directly in RAM
(e.g., a stray bit flip in the private-key bytes sitting in memory, rather
than in a register mid-computation) is a different, also-real SEU scenario
that this campaign does not sample. The task description allows "a register
or memory word"; this pass uses registers only, given the time available.
Memory-word fault injection (flipping a byte of the private key or nonce
buffer directly in RAM via `set *(unsigned int*)<addr> = ...` in GDB) is
mechanically straightforward to add with the same harness and is noted as
an open extension in `docs/notes/phase2_taskC_summary.md`.

## When: a random point inside the signing function

Each trial breaks on the real signing function's entry (by symbol:
`mbedtls_ecdsa_sign_det_ext`, `mbedtls_ecdsa_sign`, `crypto_sign_detached`,
or `PQCLEAN_MLDSA44_CLEAN_crypto_sign_signature` — see
`docs/notes/harness_design.md`), then single-steps a uniformly random number
of machine instructions, from 1 to 40, before flipping the bit. This window
(up to 40 instructions past entry) was chosen to land inside the early-to-
middle body of each signing function — where private-key material,
pointers to it, and the first stages of nonce generation / scalar
arithmetic are being loaded and used — without requiring a hand-disassembly
of each function to find a "perfect" instruction (which would bias the
sample toward whatever the experimenter guessed was most interesting).
**Why this window, and not "the whole function":** the three signing
functions differ enormously in total instruction count (a PQClean
lattice-sampling loop is far longer than a single ECDSA scalar
multiplication's setup code), so a fixed small window measured from entry
is the only timing definition that is comparable across all three
algorithms without separately profiling each one's full length; the
tradeoff, stated plainly, is that later phases of long functions (e.g. deep
inside ML-DSA's rejection-sampling loop) are under-sampled relative to
early phases. This is a scope limitation of this pass, not a hidden claim
of full-function coverage.

## Why the key/nonce path, specifically

The three algorithms being tested are exactly the ones whose signing
operation, if faulted in the right place, is documented in the literature
as able to leak the private key to an attacker who only sees the resulting
(faulty or inconsistent) signature:
- **ECDSA**: a faulted or repeated nonce `k` lets an observer solve for the
  private key from two signatures (classic ECDSA nonce-reuse attack); a
  fault during modular reduction of `k` or `d` can have the same effect.
- **Ed25519**: deterministic nonce derivation means a fault that changes the
  effective nonce, or that is released without being caught, can similarly
  expose key material across two otherwise-identical runs.
- **ML-DSA (Dilithium)**: the rejection-sampling signing loop that discards
  "bad" candidate signatures is a documented fault target in the
  post-quantum fault-attack literature (a fault that defeats the rejection
  check can release a signature that leaks the secret key vector).

This is why the fault window targets the early-to-mid body of the signing
function itself (where these secret-dependent computations happen), rather
than, say, hashing the message (a public value) or formatting the final
output bytes (post-secret-dependent-computation).

## Reproducibility

Random seed: **1337**, fixed in `harness/qemu_inject.py`
(`RANDOM_SEED = 1337`), used to seed Python's `random.Random` once per
campaign run; `stepi` count, register, and bit position for every trial are
drawn from that single seeded generator in a fixed order (iterating targets
in dict order, trials in a fixed inner loop) so the exact same sequence of
faults is reproduced on any re-run with the same trial count.

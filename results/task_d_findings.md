# Task D findings, in plain terms

## The headline result

**Under a targeted fault, all four algorithms leak the private key** (or,
for ML-DSA, a secret key polynomial) **completely, every time, in this
project's attack implementations.** Under the actual random single-bit
register faults the Task C campaign produced, **none of the real invalid
signatures were exploitable, for all four non-RSA algorithms** — and this
is a finding about the *campaign's design*, not about the attacks or the
algorithms' real-world robustness. See `results/task_d_summary.csv` for
the numbers; this file explains why, in plain language.

## Random faults vs. targeted faults — why the gap is so large

Every attack in this project needs a *specific kind* of corruption to be
mathematically invertible: the same nonce/masking-value reused across two
signatures, a known/biased nonce across many signatures, or a predictable
single-value corruption (like a one-bit flip of a hash). Task C's campaign
deliberately sampled *uncontrolled* faults — a random bit, in a random
register, at a random moment — and almost none of them happened to land in
exactly the right place to satisfy those preconditions. That is expected
and is the whole point of running both a random campaign (Task C) and
targeted positive controls (Task D2): the random campaign tells you how
*likely* an exploitable fault is to occur on its own; the targeted controls
tell you *how bad it is* when the "right" fault happens.

A second, more fundamental limitation: **Task C's target binaries each sign
only one fixed message, every single trial.** Three of the four attacks
(Ed25519, ECDSA's lattice method, ML-DSA) fundamentally need either (a) a
second signature of a *different* message to compare against, or (b)
*many* signatures with a specific bias, under the same key. A fixed-message
campaign can never produce that, no matter how many trials are run or how
the fault model is tuned. This was discovered while building Task D, not
assumed in advance, and is reported here rather than worked around by
changing the definition of "recovery" or by quietly not testing those
cases.

## Which algorithms leak, and from where

- **RSA-CRT**: leaks from **any** single-bit fault in either CRT branch
  (`s1 = m^dp mod p` or `s2 = m^dq mod q`), with no further precondition —
  this is why Phase 1's exhaustive sweep found 30/30 exploitable. This is
  the most dangerous algorithm/implementation pattern in this whole
  project: there is no "wrong place" to get faulted.
- **ECDSA P-256**: leaks fully if an attacker gets two signatures that
  share the exact same nonce-derived `r` value — either because the fault
  hit something *after* the nonce was finalized (this project's "Method
  A"), or because many signatures' nonces are biased toward small values
  (Naccache, Nguyen, Tunstall, Whelan's lattice method, "Method B"). A
  fault that changes the nonce itself defeats both methods as implemented
  here.
- **Ed25519**: leaks the signing scalar (half the expanded secret key) if
  a fault corrupts the internal challenge hash *after* the public nonce
  point `R` was already finalized and released, exactly as Romailler &
  Pelissier demonstrated on real hardware. A fault that perturbs the
  nonce itself (changing `R`) defeats this method as implemented here.
- **ML-DSA-44**: leaks a full secret-key polynomial if the masking vector
  `y` is fully reused across two signatures with different challenges —
  Groot Bruinderink & Pessl's method, proven here with a from-scratch
  linear-algebra solver. This project did not implement their *partial*
  nonce-reuse / lattice variant, nor did it implement decoding the real
  masking vector out of a live PQClean signing run.

## What this does NOT show

This does **not** show that ECDSA, Ed25519, or ML-DSA are safe against
random radiation-induced faults in general — it shows that *this
project's specific campaign design* (one fixed message, single random
register bit flips, 100 trials per algorithm/mode) did not happen to
produce the narrow fault patterns these particular attacks need. A
differently-designed campaign — multiple messages per key, or faults
targeted at the specific registers/instructions known (from the harness's
own disassembly) to hold the nonce or masking vector at a chosen moment —
could plausibly find a nonzero exploitable rate. That is explicitly future
work, not something this pass claims to have ruled out.

# Phase 2 Task C2 summary — realistic, per-algorithm fault campaigns

## What changed from Task C/D, and why

Task D3 found 0/21 real invalid signatures exploitable because Task C's
campaign had two structural limits: every trial signed the SAME single
fixed message, and the fault was always injected within the first 40
instructions of the signing function. Task C2 widens both:

- **Fault model, all campaigns**: one bit flip, in EITHER a general-purpose
  register OR a word of the current stack frame, at a random point
  anywhere across the WHOLE signing operation (not an early-instructions
  window).
- **Messages**: where the target naturally allows it (RSA-CRT's Unicorn
  signer, and the Python-level ECDSA lattice sweep), each trial signs a
  genuinely different message.

## C2a — RSA-CRT (results/raw/task_c2a_rsa_campaign.csv)

`harness/rsa_whole_function_inject.py` reimplements the Phase 1 Unicorn
RSA-CRT fault model as one continuous, instruction-counted emulation of
both CRT branches plus the combination step, injecting one bit flip at a
random instruction into a random register OR a random word of the
current 64-byte stack window.
`harness/campaign_c2a_rsa.py` ran **2000 trials, seed 2024**, each
signing a different random message, with no verify-before-release
countermeasure modeled (matching the real vulnerable population Ryan,
"Passive SSH Key Compromise via Lattices," CCS 2023, found in the wild).

Result: 73/2000 trials (3.6%) crashed the emulated CPU outright (all were
memory faults -- corrupting a stack-held return address or similar);
401/2000 (20.1%) released an invalid signature; of those, **386/401
(96.3%, 95% CI [93.9%, 97.7%]) were fully exploitable by the Bellcore
attack**. A breakdown by fault kind shows every exploitable (and every
"wrong but not exploitable") result came from a REGISTER fault; every
memory fault either crashed the emulator or had no effect on the output
-- in this implementation, the sampled 64-byte stack window apparently
did not hold the live CRT intermediate at the moment it was hit, or did,
but corrupting it crashed execution instead of producing a subtly wrong
signature. This is reported as observed, not smoothed over.

## C2b — Ed25519 and ML-DSA-44 det, "retransmission" scenario

Interpretation note: "sign the SAME message twice" is implemented
literally as signing the one fixed message each target already uses
(matching a real retransmission -- a signer asked to sign the identical
message again), rather than introducing new messages, since that is the
scenario the cited attacks actually need (same nonce/masking vector
across the compared pair).

`harness/qemu_inject_c2.py` reruns the real QEMU-ARM + gdb mechanism from
Task C, widened to a random instruction offset anywhere in [1, 4000]
(spanning the whole real call tree, confirmed by direct testing that a
full `stepi 4000` into these functions completes in a few seconds) and a
register-OR-stack-memory fault choice, across all 5 targets (**500
trials, seed 2025**, `results/raw/task_c2_qemu_campaign.csv`).
`harness/apply_attacks_to_campaign_c2.py` ran the real Task D1 attacks
against every released invalid signature.

**Ed25519-det**: 39/100 trials released an invalid signature; **0/39**
preserved the baseline R (Romailler-Pelissier's precondition was never
met, even with the 100x-wider fault window). Combined with Task C's
original 1 invalid trial (also not-R-preserving), that is 0/40 overall
-- 95% CI [0%, 8.8%].

**ML-DSA-det/hedged**: 22 and 18 invalid trials respectively; **not
measurable** for the same reason noted in Task D1/D3: this project's
attack code needs the real `z` vector and challenge seed decoded out of
the packed FIPS 204 signature bytes, which was not implemented (unpacking
PQClean's bit-packed `polyz_pack`/challenge-seed encoding is a
substantial separate task). The attack MECHANISM remains proven correct
at the semantic level by the Task D2 positive control (which uses
correctly-generated but synthetic secret/masking values with the real
from-scratch SampleInBall implementation).

## C2c — ECDSA P-256 nonce-bias / HNP sweep (results/raw/task_c2c_ecdsa_lattice_sweep.csv)

This is explicitly a Python-level model, not a QEMU register-level
re-injection: `harness/campaign_c2c_ecdsa_lattice.py` signs many
DIFFERENT messages (a fresh random hash per signature) under the real
RFC 6979 P-256 test private key, with each nonce's top `bias_bits` forced
to zero -- the same fault abstraction Naccache, Nguyen, Tunstall, Whelan
(PKC 2005) describe (they too model the fault as "zeroes some bits of k,"
not as a specific register/instruction on a specific device). Swept
`bias_bits` in {8,16,24,32,40,48,56,64} x `m_signatures` in
{5,10,15,20,25,30,40,50,60,80,100}, 3 seeds each, using the real
`fpylll`-based attack from Task D1 (already validated against the real
RFC 6979 private key in Task D2).

Result: a clean, monotonic threshold -- 8-bit bias needs ~80 signatures
for reliable (3/3 seed) recovery; 16-bit needs ~40; 24-bit needs ~25;
32-bit needs ~20; 40- and 48-bit need ~15; 56- and 64-bit need ~10.

Why not a literal QEMU campaign: ECDSA-det's nonce is a deterministic
function of the (fixed) message and key, so repeating the SAME targeted
fault on the SAME message/key via QEMU would produce the SAME biased
nonce every time (no new information across "signatures"); getting many
DIFFERENT biased nonces from the real compiled binary would need either
rebuilding it to accept many different messages, or reliably locating,
via manual reverse engineering, the exact register/instant where `k` sits
right after generation in hedged mode across many invocations -- both
substantial additional engineering judged out of scope for this pass, and
explicitly left as future work below.

## C2d — hedged ML-DSA: does hedging defeat the attack?

**Yes, and this was checked empirically, not just argued.** Running the
real compiled `mldsa_sign hedged` and `ecdsa_sign hedged` ARM Linux
binaries twice each, under `qemu-arm` with NO fault at all, same fixed
message and key both times, produced a COMPLETELY DIFFERENT signature
every time (full hex transcripts kept in this session's history; not
reproduced in full here since they are 2420 and 64+64 hex bytes long).
This is expected -- both targets draw a block of real `/dev/urandom`
output per invocation and fold it into the nonce/masking-vector
derivation, independent of the message -- but confirming it on the real
binaries, rather than only reasoning about the C source, is what this
step adds. Consequence: hedged mode means there is no "retransmission"
precondition to exploit in the first place, by design, regardless of
where any single fault lands. A fault that ALSO corrupted the random
source itself to return the same bytes twice could in principle restore
the precondition, but that is a second, compound fault outside this
project's single-bit-flip model -- noted as future work, not claimed to
have been tried.

## NOT FOUND / explicitly not done

- ML-DSA's real-signature key recovery (both modes): blocked on FIPS 204
  signature/secret-key unpacking, not implemented. Same gap as Task D1.
- ECDSA's targeted nonce-bias campaign was not run as a literal QEMU
  register-level re-injection across many real different-message
  invocations (reasoning above); it is a Python-level model using the
  same fault abstraction the cited paper itself uses.
- A compound fault that defeats hedged-mode signing by also corrupting
  the random-number source was not attempted; noted as future work.
- No new measured (as opposed to modeled) SEU rate or per-year risk
  figure was computed in Task C2 -- that remains Task F (risk model), not
  reached yet.

## No manual action needed

Task C2 required no new sudo/account/manual step beyond what Task D
already asked for and received (`python3-fpylll` in WSL).

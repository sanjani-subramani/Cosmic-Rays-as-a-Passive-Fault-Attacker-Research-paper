# Task D2 findings (re-run on the Task C2 realistic campaigns)

## The headline result, now backed by a real nonzero random-fault rate

**RSA-CRT is exploitable by truly random single-bit faults, at a real,
measured, nonzero rate: 386/401 released invalid signatures (96.3%, 95%
CI [93.9%, 97.7%]) were fully exploitable by the Bellcore attack**, across
2000 trials that each signed a different random message and injected a
single bit flip into a random register or stack word at a random point
across the whole signing operation (`results/raw/task_c2a_rsa_campaign.csv`).
This is the result Task C2 asked for, and it stands in contrast to Task D's
original finding of 0/21 exploitable real faults across all four
algorithms — that result was an artifact of a campaign that never gave
ECDSA, Ed25519, or ML-DSA's attacks their real precondition, not evidence
that random faults are safe for any of these schemes.

**This has real-world precedent, not just a toy-key echo of it.** Ryan,
"Passive SSH Key Compromise via Lattices," CCS 2023 (eprint.iacr.org/2023/1711),
found 4,962 naturally-faulty RSA-CRT signatures in the wild from SSH
servers across four manufacturers (Cisco, Hillstone Networks, Mocana,
Zyxel), which factored 189 distinct RSA public keys — obtained purely by
passively watching normal SSH traffic for devices that occasionally
glitch on their own and send out the faulty signature unchecked. This
project's 96.3% conditional exploit rate and Ryan's real-world finding
describe the exact same failure mode: once an RSA-CRT device releases an
invalid signature at all, the attack almost always works.

## Why RSA-CRT is different from the EC/PQC schemes

RSA-CRT's Bellcore attack needs only ONE thing: that exactly one of the
two CRT branches (`s1 mod p`, `s2 mod q`) was corrupted while the other
was computed correctly. A random single-bit fault landing ANYWHERE in
either branch's computation already satisfies this — there is no further
"narrow window" to land in. That is why RSA-CRT's real exploitable rate
is close to 100% of its invalid-signature rate.

ECDSA, Ed25519, and ML-DSA's attacks instead need the fault to land in a
*specific, narrow phase* of signing — after the nonce/masking vector is
already fixed, but before (or exactly at) the challenge/response step —
while leaving the nonce/masking vector itself untouched. Task C2
deliberately widened the fault window from Task C's first-40-instructions
limit to up to 4000 instructions (spanning the real compiled function's
whole call tree), specifically to test whether a wider random window
would find this narrow phase. **It still found 0/40 exploitable Ed25519
trials and 0/3 exploitable ECDSA trials, combined across Task C and Task
C2's campaigns** (`results/raw/task_d2_attack_log.csv`). Every one of the
40 real invalid Ed25519 signatures had already changed its nonce-derived
`R` value, meaning the fault perturbed the nonce computation (or something
feeding into R's final packed bytes) well before the real compiled
libsodium code reaches the challenge step externally observably, even
for faults landing very late in the function's instruction stream. This
is a genuine, measured, non-manufactured result: in this project's model,
random single-bit faults on these implementations essentially never
produce the specific exploitable structure, no matter how wide a window
is sampled, while a deliberately *targeted* fault (Task D2's positive
controls, and Task C2c's ECDSA nonce-bias sweep below) recovers the key
every time.

## ECDSA's targeted nonce-bias attack as a function of signature count

Task C2c swept how many biased-nonce signatures the real HNP lattice
attack (Naccache, Nguyen, Tunstall, Whelan, PKC 2005) needs to recover
the real RFC 6979 test private key, for a targeted fault that forces the
top `bias_bits` of each nonce to zero (`results/raw/task_c2c_ecdsa_lattice_sweep.csv`):

| bias (bits forced to 0) | signatures needed for 100% recovery (3/3 seeds) |
|---|---|
| 8  | ~80 |
| 16 | ~40 |
| 24 | ~25 |
| 32 | ~20 |
| 40 | ~15 |
| 48 | ~15 |
| 56 | ~10 |
| 64 | ~10 |

The pattern is exactly what the theory predicts: a more severe bias (more
bits forced to zero) needs fewer signatures to recover the key, because
each signature leaks proportionally more information about the nonce.
Crucially, every signature in this sweep used a DIFFERENT message (a
fresh random hash each time) under the SAME private key — this is a
Python-level model of the fault's effect on the nonce (as the cited
paper itself describes the fault abstractly), not a literal QEMU
register-level re-injection repeated across many messages; that
distinction, and why it was taken, is explained in
`docs/notes/phase2_taskC2_summary.md`.

## Hedged mode: a genuine, structural defense (a finding, not a failure)

Task C2d asked whether hedged ML-DSA defeats the attack, and the answer
is a clean, structural yes, for a reason worth stating plainly: hedged
signing draws fresh, per-call randomness INDEPENDENT of the message and
XORs or folds it into the nonce/masking-vector derivation. This was
confirmed empirically, not just argued: running the real compiled
ML-DSA-44-hedged and ECDSA-hedged ARM Linux binaries twice each, with the
SAME message, key, and NO fault at all, produced two COMPLETELY DIFFERENT
signatures both times (see the raw hex output discussed in
`docs/notes/phase2_taskC2_summary.md`). Every attack in this project
needs the nonce or masking vector to repeat (or be predictably biased)
across two or more signatures; hedged mode breaks that precondition by
design, before a fault even enters the picture. A fault could still defeat
hedging if it ALSO corrupted the random-number source itself to return a
fixed value — but that is a second, compound fault, outside this
project's single-bit-flip model, and is noted as explicit future work.

## What this does NOT show

This still does not show that ECDSA, Ed25519, or ML-DSA are immune to
radiation-induced key leakage in general — only that, under this
project's specific (now much wider) random single-bit fault model, the
narrow precondition their known attacks need was not found by chance.
RSA-CRT's near-100% conditional exploit rate, and the real-world SSH
precedent, say the opposite is true for RSA-CRT specifically: once ANY
single-bit fault escapes detection for that scheme, the key is
essentially always recoverable.

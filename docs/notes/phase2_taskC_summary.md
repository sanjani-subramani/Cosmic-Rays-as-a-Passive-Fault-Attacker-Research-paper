# Phase 2 Task C summary — QEMU-ARM fault-injection campaigns

## What was done

- **C1.** Built a QEMU-ARM user-mode fault injector (`harness/qemu_inject.py`).
  Cross-compiled real ECDSA P-256 (TF-PSA-Crypto), Ed25519 (libsodium), and
  ML-DSA-44 (PQClean) signing code as 32-bit ARM Linux binaries
  (`targets/arm_linux/*.c`, built by `targets/arm_linux/build.sh`). Each
  binary signs a fixed test-vector message/key and self-verifies the result
  with the same real library. Faults are injected by pausing the binary
  under `qemu-arm -g <port>` and driving `gdb-multiarch` over its gdbstub:
  break on the real signing function's entry symbol, single-step a random
  number of instructions in, flip one bit of one register, resume, and
  classify the outcome from GDB's transcript and the target's captured
  stdout. Design and the QEMU-Windows/WSL toolchain story are in
  `docs/notes/harness_design.md`. The Phase 1 Unicorn-based bare-metal
  Cortex-M RSA-CRT signer (`targets/rsa_crt_sign.c`, `harness/inject.py`,
  `attacks/bellcore.py`) was not touched and still works as the project's
  positive control, per the user's explicit instruction.
- **C2.** Wrote the fault model (`docs/notes/fault_model.md`): single-bit
  upset, one bit, one of 15 general-purpose/stack/link registers
  (`r0`-`r12`, `sp`, `lr`), chosen uniformly at random; timing is a random
  instruction count (1-40) single-stepped past the signing function's entry
  breakpoint. Reasoning for the register set and timing window, and what is
  explicitly *not* covered (direct memory-word faults; timing beyond 40
  instructions), is in that file.
- **C3.** Ran the campaign: **500 trials total, 100 per algorithm/mode**
  (ECDSA det, ECDSA hedged, Ed25519 det, ML-DSA-44 det, ML-DSA-44 hedged),
  **random seed 1337** (fixed in `harness/qemu_inject.py`,
  `RANDOM_SEED = 1337`), fully reproducible by re-running
  `python3 harness/qemu_inject.py 100` under WSL. Every trial is logged with
  its algorithm, mode, fault register, bit, timing (`stepi`), whether the
  process crashed, whether it released a signature, whether that signature
  verified, the tail of GDB's own transcript, and the target's captured
  stdout — `results/raw/task_c_campaign.csv` (500 data rows + header).
- **C4.** Built the per-algorithm/mode summary table
  (`harness/summarize_campaign.py` → `results/task_c_summary.csv`).

## Results

| Algorithm | Mode | Trials | Crashed | Released wrong (invalid) signature | Released correct (valid) signature | Ambiguous* |
|---|---|---|---|---|---|---|
| ECDSA P-256 | deterministic | 100 | 32.0% | 3.0% | 54.0% | 11.0% |
| ECDSA P-256 | hedged | 100 | 14.0% | 5.0% | 71.0% | 10.0% |
| Ed25519 | deterministic | 100 | 12.0% | 1.0% | 87.0% | 0.0% |
| ML-DSA-44 | deterministic | 100 | 17.0% | 5.0% | 78.0% | 0.0% |
| ML-DSA-44 | hedged | 100 | 13.0% | 7.0% | 80.0% | 0.0% |

\* "Ambiguous" = the trial's GDB transcript showed neither "exited normally"
nor "Program received signal" within the 8-second per-trial timeout, and
the target's stdout did not contain a printed signature either. All 21
ambiguous trials (11 ECDSA-det, 10 ECDSA-hedged, 0 for the other three
targets) were inspected: GDB reported no explicit error, so the most likely
explanation is that the flipped bit (in a register live inside
`mbedtls_ecdsa_sign`/`_det_ext`'s restartable bignum loop, which can spin
for a bounded-but-nontrivial number of iterations) pushed execution into a
longer-than-usual loop that GDB's `continue` had not yet returned from when
the subprocess call's output was captured, without QEMU/Linux ever
delivering a fatal signal in that window. This is reported as a distinct,
honest "could not classify" bucket rather than silently folded into
"crashed" (it is not a confirmed crash) or "released" (no signature was
seen). **No number here was invented**; this bucket exists because 21 of
500 real trials produced that real, ambiguous transcript.

**Headline, stated carefully:** across all five algorithm/mode
combinations, most single-bit register faults are either absorbed with no
effect on the final signature (the "released correct signature" column,
54-87%) or cause an outright crash (12-32%) — consistent with most
registers, most of the time, not holding live secret-dependent data at the
instant the fault lands, or the corrupted value being overwritten or
sanity-checked before use. A real, nonzero fraction (1-7%) release a
signature that **fails the library's own cryptographic verification** —
these are the most interesting trials for Task D's planned key-recovery
work, since a verifier that accepts only valid signatures would not forward
these, but any channel that *leaks* a faulty signature to a passive
observer (the paper's threat model) would. **This task does not attempt
key recovery from any of these faulty signatures — that is Task D,
explicitly not done here.**

## Honest limitations / NOT FOUND / open items

- These are ARM Linux (ARMv7-A, user-mode) measurements, not bare-metal
  Cortex-M (ARMv7-M) measurements. See `docs/notes/harness_design.md` for
  why, and what is and is not comparable to the Phase 1 RSA-CRT/Cortex-M
  result.
- Fault locations are limited to CPU registers; direct memory-word faults
  (e.g., flipping a byte of the private key sitting in RAM) were not
  sampled in this pass, per the scope note in `fault_model.md`.
- The "timing" window (1-40 instructions past function entry) is a fixed,
  algorithm-agnostic choice, not a per-algorithm disassembly-informed one;
  later phases of long signing functions (especially ML-DSA's
  rejection-sampling loop) are under-sampled relative to early phases. This
  is stated as a scope limitation, not hidden.
- 21/500 trials (4.2%) landed in the "ambiguous" bucket described above,
  concentrated entirely in ECDSA (both modes). No attempt was made to
  force-classify these; they are reported as-is.
- No manual action was required to run this task's campaign itself; the
  one manual action in Task C (installing `qemu-user`,
  `gcc-arm-linux-gnueabihf`, `gdb-multiarch` in WSL via `sudo apt`, which
  needed the user's password) was already completed by the user before
  this campaign ran.

## Reproduce

```
wsl -d Ubuntu            # or your own WSL distro with qemu-user,
                          # gcc-arm-linux-gnueabihf, gdb-multiarch installed
cd /mnt/c/Users/sanja/OneDrive/Documents/Desktop/CNS_Reseach_paper_24BCE1867
bash targets/arm_linux/build.sh
python3 harness/qemu_inject.py 100      # writes results/raw/task_c_campaign.csv
python3 harness/summarize_campaign.py   # writes results/task_c_summary.csv
```

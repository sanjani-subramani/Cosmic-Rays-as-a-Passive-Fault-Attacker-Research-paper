# Task E: cross-checking the harness across two independent emulators

## Why this exists

This project has no access to physical hardware or a real radiation test
facility. **This cross-check -- comparing two independently-built
emulators of the same CPU architecture, running the same algorithm -- is
this project's substitute for testing on physical silicon, stated
plainly: it is not equivalent to a real hardware fault-injection or
irradiation test, and does not substitute for one.** What it CAN show is
that the measured exploitable rate reflects the fault model and the
RSA-CRT algorithm itself, rather than being an artifact specific to one
emulator's internals.

## The two runs

| | Unicorn (Phase 1/Task C2a) | QEMU-ARM (Task E, this file) |
|---|---|---|
| CPU model | bare-metal ARM Cortex-M3 (Thumb), no OS | real ARM Linux (armhf) user-mode process |
| Source | `targets/rsa_crt_sign.c` | `targets/arm_linux/rsa_crt_sign.c` (the same 3 functions, copied verbatim -- see that file's header) |
| Compiler/ABI | a Cortex-M cross-compile (Phase 1 toolchain) | `arm-linux-gnueabihf-gcc -static -O1` |
| Harness | `harness/rsa_whole_function_inject.py` + `harness/campaign_c2a_rsa.py` | `harness/qemu_inject_rsa_crosscheck.py` |
| Fault model | 1 bit, register or 64-byte stack word, random instruction across the whole signing op | 1 bit, register or 64-byte stack word, random instruction across the whole `main()` call tree (break at `main`, `stepi` up to 2000) |
| Trials | 2000, seed 2024, different random message per trial | 300, seed 2026, different random message per trial |
| Data | `results/raw/task_c2a_rsa_campaign.csv` | `results/raw/task_e_rsa_qemu_crosscheck.csv` |

## Results

**Overall (register + memory faults combined):**

| | n invalid released | n exploitable (Bellcore) | rate | 95% CI |
|---|---|---|---|---|
| Unicorn | 401 | 386 | 96.3% | [93.9%, 97.7%] |
| QEMU-ARM | 68 | 60 | 88.2% | [78.5%, 93.9%] |

These two confidence intervals only just touch, and a two-proportion
z-test gives z = 2.83 (p ~ 0.005) -- **the overall rates are NOT
statistically indistinguishable.** Reported honestly, not smoothed over.

## Why the overall rates differ, and the breakdown that explains it

Splitting by fault kind:

| | register faults: full/total | memory faults: full/total |
|---|---|---|
| Unicorn | 386/401 (96.3%) | 0/0 (every memory fault either crashed the emulator or had no effect -- see Task C2a's writeup) |
| QEMU-ARM | 34/34 (100%) | 26/34 (76.5%) |

**Register-fault-only results agree closely: 96.3% (Unicorn) vs. 100%
(QEMU-ARM, n=34), CI [93.9%, 97.7%] vs. [89.8%, 100%] -- overlapping, and
a two-proportion z-test gives z = -1.15 (not significant at any
conventional level).** The overall-rate difference comes entirely from
MEMORY faults, and the reason is a genuine, explainable difference in
compiled code, not an emulator defect: the Unicorn harness calls
`crt_branch`/`crt_combine` as three separate emulator invocations with a
hardcoded 64-byte stack window that, in that specific bare-metal calling
convention, never happens to hold the live CRT intermediate value when
sampled (every memory fault there either crashed the core outright or had
no effect at all, as already noted in `docs/notes/phase2_taskC2_summary.md`).
The QEMU-ARM build instead compiles a single `main()` with GCC -O1 for a
real Linux ABI, where the compiler's own register allocator spills `s1`
to a real stack slot across the second `crt_branch` call (needed to keep
it alive while `s2` is computed) -- so a random memory fault in that
build's stack window CAN and does hit the live, in-flight CRT
intermediate, and about 76% of the time, when it does cause an invalid
signature, it is exploitable (lower than register-fault's ~100%, because
a memory-word fault can also corrupt bookkeeping -- e.g. a loop counter
or the compiler's `s2`-restore slot -- that corrupts BOTH CRT branches
together, breaking Bellcore's "exactly one branch wrong" precondition;
reported here, not smoothed over).

## Conclusion

The RSA-CRT algorithm's core exploitability under a REGISTER fault --
the fault type that is genuinely comparable because it depends only on
the algorithm's data-flow and not on a specific compiler's stack-layout
choices -- is confirmed to agree between two independently-built
emulators (96.3% vs. 100%, overlapping 95% CIs, z = -1.15). The overall
(register+memory) rates differ because the two different compiled
binaries place the live CRT intermediate in memory differently, which is
itself informative (it shows RSA-CRT's exploitability from a memory-word
fault depends on compiler code generation, a real and citable
engineering finding for the discussion section) rather than a flaw in
either emulator.

**This cross-check is a substitute for, not equivalent to, testing on
real hardware.** Neither Unicorn nor QEMU model cycle-accurate timing,
real SRAM physical fault patterns (e.g. multi-bit upsets from a single
particle strike), ECC/parity hardware, or genuine analog effects. The
agreement shown here supports only the narrower claim that this
project's SOFTWARE fault-injection methodology is not an artifact of one
specific emulator's implementation.

# Phase 2 Task C1 — QEMU-ARM fault-injection harness design

## Decision (from the user, stated verbatim)

> DECISION made: use the QEMU-ARM approach for fault injection. Do NOT
> hand-port the libraries to bare-metal Cortex-M. Keep the Phase-1 bare-metal
> Cortex-M RSA-CRT signer in Unicorn as the anchor and positive control.

So this project now runs **two separate, honestly different, emulation setups**:

| | RSA-CRT (Phase 1 anchor) | ECDSA / Ed25519 / ML-DSA-44 (Task C) |
|---|---|---|
| Emulator | Unicorn (CPU-only emulation) | QEMU-ARM user-mode (`qemu-arm`) |
| What runs | Bare-metal Cortex-M (Thumb), no OS | ARM Linux (armhf) user-mode ELF binary |
| Toolchain | ziglang as Cortex-M cross-compiler | `arm-linux-gnueabihf-gcc` (WSL/Ubuntu `gcc-arm-linux-gnueabihf`) |
| Fault injection | Direct Unicorn register/memory API, no debugger | `gdb-multiarch` attached to QEMU's gdbstub |
| Attack code | `attacks/bellcore.py` | n/a in this task (C covers fault campaigns only; key recovery is Task D) |

**This is a real architectural difference, not a detail to gloss over.** The
three real crypto libraries (Mbed TLS/TF-PSA-Crypto, libsodium, PQClean) are
not written for, or trivially portable to, a bare-metal Cortex-M target
without an OS (they expect a C library, a heap, in several cases a working
`/dev/urandom` or platform RNG, and in PQClean's case a `randombytes`
callback). Porting all three to bare-metal Cortex-M was attempted in spirit
during Task B and found to be a much larger undertaking than the toy RSA-CRT
signer; the user's Task C instructions explicitly take that off the table in
favor of QEMU-ARM Linux user-mode emulation. The RSA-CRT signer stays
bare-metal/Unicorn, unchanged, as the project's positive control.

**Consequence for interpreting Task C results:** a "fault" here is a bit
flip in a general-purpose CPU register of an ARMv7-A core running Linux user
mode, not a bit flip in a Cortex-M (ARMv7-M) microcontroller register. The
instruction set and calling convention (AAPCS) are the same family, and the
C source code being executed is unmodified real cryptographic code, so the
*software-level* fault behavior (which operations are vulnerable, whether a
flipped register propagates into the signature) is a meaningful, real
measurement. The *platform* (full Linux user process vs. bare-metal MCU) is
not identical to a satellite's actual flight computer, and that gap is
reported here, not hidden.

## Why WSL/Linux, not native Windows

QEMU's official Windows build (installed via `winget install
SoftwareFreedomConservancy.QEMU`, version 11.2.0) ships only the
**full-system** emulators (`qemu-system-arm.exe` and so on). It does **not**
ship `qemu-arm.exe`, the **user-mode** emulator that runs a single Linux ELF
binary directly (translating Linux syscalls to the host kernel). User-mode
QEMU is fundamentally a Linux-host feature — there is no Windows syscall
translation layer for it — so no amount of searching the Windows install
finds it; it isn't there to find.

This machine already has WSL2 with Ubuntu 24.04 installed (confirmed via
`wsl -l -v`). The user installed, in their own WSL terminal (sudo needs a
password this automated session does not have — stopped and asked per the
project's hard rules, then the user ran it):

```
sudo apt update && sudo apt install -y qemu-user qemu-user-binfmt \
    gcc-arm-linux-gnueabihf gdb-multiarch binutils-arm-linux-gnueabihf
```

Verified present: `qemu-arm` (QEMU 8.2.2), `arm-linux-gnueabihf-gcc` (GCC
13.3.0), `gdb-multiarch` (GDB 15.1) — all real Ubuntu packages, free, no
account needed beyond the WSL login the user already had.

The repository folder is reached from WSL at
`/mnt/c/Users/sanja/OneDrive/Documents/Desktop/CNS_Reseach_paper_24BCE1867`
(the same files, same git history — WSL mounts the Windows drive).

## Target binaries

Source: `tools/arm_targets/{ed25519_sign,ecdsa_sign,mldsa_sign}.c` (not
committed binaries — the `.c` sources are tracked; the vendor library source
trees under `tools/vendor/` and the compiled `tools/arm_bin/*` binaries are
gitignored and rebuilt from `targets/SOURCES.md`'s pinned commits).

Each binary:
1. Loads a **fixed, hardcoded key** (the same key used in the Task B host
   correctness tests, so it is a real, cited test vector — RFC 8032 TEST 1
   for Ed25519, RFC 6979 Appendix A.2.5 for ECDSA, a fixed all-zero PQClean
   keygen seed for ML-DSA).
2. Signs one fixed message with the real library code (statically linked,
   cross-compiled for `arm-linux-gnueabihf` with `arm-linux-gnueabihf-gcc
   -static`).
3. **Self-verifies** the signature it just produced, using the same real
   library's verify function, and prints `VERIFY:0` (valid) or a non-zero
   code (invalid). This is what lets the campaign classify a fault's result
   as a *valid* signature even for hedged (randomized) modes, where the
   output cannot be compared byte-for-byte against a fixed baseline.
4. Exits.

Modes: `ecdsa_sign det|hedged`, `mldsa_sign det|hedged` (argv-selected);
`ed25519_sign` has no mode argument because libsodium's Ed25519 is
deterministic-only (documented already in Task B).

Build scripts: `tools/build_arm.sh`, `tools/build_arm_ecdsa.sh`,
`tools/build_arm_mldsa.sh` (gitignored `tools/`, same vendor source layout as
Task B's host correctness tests, just compiled with
`arm-linux-gnueabihf-gcc -static` instead of `ziglang cc` for x86-64).

No-fault baseline correctness (re-verified on ARM, under qemu-arm, not just
on the x86-64 host from Task B):

| Target | Mode | Result |
|---|---|---|
| ed25519_sign | det | Signature byte-identical to the RFC 8032 TEST 1 vector; `VERIFY:0` |
| ecdsa_sign | det | r,s byte-identical to the RFC 6979 Appendix A.2.5 vector; `VERIFY:0` |
| ecdsa_sign | hedged | Valid (randomized) signature; `VERIFY:0` |
| mldsa_sign | det | Same signature on repeated runs (confirmed determinism); `VERIFY:0` |
| mldsa_sign | hedged | Valid (randomized) signature; `VERIFY:0` |

## Injector mechanism

`harness/qemu_inject.py` (run under WSL's `python3`, no extra packages —
only the Python standard library and `gdb-multiarch`'s own built-in Python
interpreter, which this script does not even need since register/memory
edits are done with plain GDB expression syntax):

For each trial:
1. Pick a free TCP port.
2. Start `qemu-arm -g <port> <binary> [args]`. This loads the ELF, and
   **pauses before the first instruction**, waiting for a GDB remote-stub
   connection (QEMU's `-g` flag — the same mechanism QEMU documents for
   remote debugging, used here as the "equivalent scripted mechanism" the
   task allows in place of a bespoke single-step API).
3. Connect `gdb-multiarch -nx -batch` to `target remote :<port>`.
4. `break <signing function symbol>` (the binaries are built unstripped, so
   GDB resolves real function names directly — `mbedtls_ecdsa_sign_det_ext`,
   `mbedtls_ecdsa_sign`, `crypto_sign_detached`,
   `PQCLEAN_MLDSA44_CLEAN_crypto_sign_signature`).
5. `continue` to that breakpoint.
6. `stepi <N>` — single-step N machine instructions further into the
   function (N is the "timing" of the fault; see `fault_model.md`).
7. `set $<reg> = $<reg> ^ (1 << <bit>)` — flip exactly one bit of one
   general-purpose register. This is plain GDB expression syntax; no custom
   Python scripting inside GDB was needed.
8. `continue` to let the (possibly faulted) program run to completion.
9. Classify the trial from GDB's own transcript and the target binary's
   captured stdout (redirected to a file, independent of the GDB session):
   - **Crashed**: GDB's output contains `Program received signal` (QEMU/Linux
     delivered a signal — typically `SIGSEGV`), or the whole trial timed out.
   - **Released a signature**: the captured stdout contains `SIG:` or
     `SIG_R:` (the target printed a signature before exiting).
   - **Valid**: the captured stdout contains `VERIFY:0` (the target's own
     real-library self-check passed).
10. Kill any still-running `qemu-arm` process and move to the next trial.

A single manual trial was run and inspected end-to-end before any automated
campaign, to confirm the mechanism (see "Manual validation" below).

## Manual validation (one trial, by hand, before scripting)

```
qemu-arm -g 1234 tools/arm_bin/ed25519_sign > /tmp/out.txt 2>&1 &
gdb-multiarch -nx -batch -ex "set pagination off" -ex "target remote :1234" \
  -ex "break crypto_sign_detached" -ex "continue" -ex "stepi 10" \
  -ex 'print/x $r5' -ex 'set $r5 = $r5 ^ 1' -ex 'print/x $r5' -ex "continue"
```

Result: breakpoint hit, `$r5` read as `0x58274`, flipped to `0x58275`,
execution resumed, process **exited normally**, and printed the exact
no-fault baseline signature — i.e. this specific fault (bit 0 of r5, 10
instructions into `crypto_sign_detached`) did not propagate to the output.
That is itself a real, correctly-recorded result (not every single-bit fault
changes the outcome); the automated campaign records many such trials across
random registers/bits/timings to measure the real rate.

## Honesty notes / limitations

- These are **not** bare-metal Cortex-M measurements. See the table above.
- The "timing" parameter (`stepi` count) is in units of *machine
  instructions after the function's entry breakpoint*, not wall-clock time
  or CPU cycles — QEMU user-mode emulation does not model cycle-accurate
  timing, and this project makes no cycle-accurate claims.
- Faulting a register that currently holds a *pointer* (common for the first
  few instructions of a function, per the AAPCS calling convention) usually
  produces a crash (bad dereference) rather than silent data corruption —
  this is expected and is exactly what the campaign measures, not an
  artifact to filter out.
- No manual action is required to use the harness itself; the only manual
  step was the one-time `apt install` above, already done by the user.

# Phase 1 positive control: Bellcore attack via emulated ARM Cortex-M signing

## What this shows
A single bit flip in one CRT branch of an RSA-CRT signature, during signing
on compiled, emulated ARM Cortex-M3 (Thumb) machine code, is enough for a
passive attacker who only sees the faulty signature to recover the full
RSA private key. We also show that the standard "verify before release"
countermeasure blocks the faulty signature from ever being sent.

## Components
- [`targets/rsa_crt_sign.c`](../targets/rsa_crt_sign.c) — from-scratch RSA-CRT signer (see file header for scope: ~15-bit toy primes, not RSA-2048; algorithm is textbook CRT-RSA per PKCS#1 / Boneh-DeMillo-Lipton).
- [`targets/key_setup.py`](../targets/key_setup.py) — generates/holds the fixed demo RSA-CRT key.
- [`harness/inject.py`](../harness/inject.py) — loads the compiled `.o` into Unicorn (ARM/Thumb), runs the two CRT branches as separate emulator calls, optionally flips one bit of one branch's result in between, then runs the combination step.
- [`attacks/bellcore.py`](../attacks/bellcore.py) — given a faulty signature, computes `gcd(sig^e - m mod n, n)` to recover a prime factor and the full private key.
- [`results/sweep_bellcore.py`](sweep_bellcore.py) — sweeps every bit position x both CRT branches and confirms all are exploitable.

## Toolchain actually used
- Compiler: `ziglang` (bundled Clang/LLVM), target `thumb-freestanding-eabi`, `-mcpu=cortex_m3`. (`arm-none-eabi-gcc` could not be silently installed in this automated session; see [docs/notes/setup.md](../docs/notes/setup.md).)
- Emulator: `unicorn` (ARM, Thumb mode).
- Object parsing: `pyelftools`.
- Attack math: Python's built-in `math.gcd` and `pow(x, -1, m)` (modular inverse); `pycryptodome` used only for RSA key generation in `key_setup.py`.

## Exact commands to reproduce
From the repo root, with the virtual environment active:
```
.venv\Scripts\python harness\inject.py --no-fault --verify
.venv\Scripts\python harness\inject.py --fault-bit 3 --fault-branch s1 --verify
.venv\Scripts\python attacks\bellcore.py --sig 604714977 --m 123456789 --e 11 --n 762726953
.venv\Scripts\python results\sweep_bellcore.py
```
(Recompiling the C source, if changed:
```
.venv\Scripts\python -m ziglang cc -target thumb-freestanding-eabi -mcpu=cortex_m3 -Os -ffreestanding -fno-builtin -c targets\rsa_crt_sign.c -o tools\rsa_crt_sign.o
```
)

## Results obtained (this run)

### 1. Unfaulted baseline
```
message m        = 123456789
s1 (true)        = 16506
s2 (true)        = 16246
signature        = 200174566
verify_before_release: ACCEPT (would be released)
```
This matches the signature independently computed in Python (`targets/key_setup.py`'s self-check), confirming the emulated ARM code is correct.

### 2. Faulted run (bit 3 of s1 flipped)
```
s1 (used/faulty) = 16498   <-- FLIPPED bit 3
s2 (used/faulty) = 16246
signature        = 604714977
verify_before_release: REJECT (fault detected, signature suppressed)
```
The countermeasure correctly blocks this signature from being released.

### 3. Bellcore key recovery from the faulty signature alone
```
$ python attacks/bellcore.py --sig 604714977 --m 123456789 --e 11 --n 762726953
Attack SUCCEEDED.
  recovered p = 26903
  recovered q = 28351
  recovered d = 69333791
  check: p*q == n : True
```
This exactly matches the true private key (`p=28351, q=26903, d=69333791` — order of p/q is arbitrary since the attack only finds "a factor"). **The attacker needed only the public key (n, e), the message, and the one faulty signature — no other access to the device.**

### 4. Full sweep: every single-bit fault on either CRT branch
`results/sweep_bellcore.py` flips each of the 15 bits of the toy prime width, on each of the two CRT branches (30 cases total):
```
30/30 fault cases recovered a nontrivial factor of N.
All single-bit faults on either CRT branch were exploitable, as predicted by the Bellcore attack.
```

## What this establishes for the paper, and what it does NOT yet establish
**Established:** the mechanism works end-to-end, in emulation, on compiled ARM machine code, for every single-bit fault location we tested in the CRT combination path, and the standard countermeasure (verify-before-release) is effective against it in this setting.

**NOT yet established (Phase 2+):**
- This uses a reduced-size (~30-bit) modulus, not RSA-2048. Scaling requires a real bignum implementation.
- The fault is injected directly into the function's return value in emulated memory between two Python-level Unicorn calls, not via a hardware-realistic single-event-upset model inside one continuously running signing routine (i.e., we have not yet injected faults mid-instruction inside a single monolithic `rsa_crt_sign` call via code hooks at arbitrary cycle counts; that finer-grained model is next).
- We have not yet connected this to the orbit radiation rates in `data/radiation/seu_rates.csv` (that is RQ2, not this positive control).
- We have not yet tested ECDSA/EdDSA or ML-DSA fault behavior (RQ1 covers those; this positive control only covers RSA-CRT/Bellcore, the simplest and most completely leaking case).

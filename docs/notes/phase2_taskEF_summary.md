# Phase 2 Task E/F summary -- harness cross-check and risk model (RQ2)

## Task E: cross-check

`targets/arm_linux/rsa_crt_sign.c` compiles the SAME RSA-CRT functions as
the Phase 1 Unicorn bare-metal target (copied verbatim) as a normal ARM
Linux process, so the identical algorithm can be fault-injected under a
SECOND, independently-built emulator (QEMU-ARM + gdb) with the same
widened whole-function fault model used throughout Task C2.

300 QEMU trials (seed 2026) vs. 2000 Unicorn trials (seed 2024, Task
C2a), both signing a different random message per trial:

- **Register-fault-only exploitable rate agrees closely**: 96.3%
  (Unicorn, n=401) vs. 100% (QEMU, n=34), overlapping 95% CIs, two-
  proportion z = -1.15 (not significant).
- **Overall (register+memory) rates differ**: 96.3% vs. 88.2%, z = 2.83
  (statistically significant). Explained, not hidden: the two different
  compiled binaries place the live CRT intermediate in memory
  differently (Unicorn's bare-metal harness's hardcoded 64-byte stack
  window never holds it live; QEMU's real Linux-ABI `main()` stack frame,
  compiled with GCC -O1, genuinely spills `s1` there across the second
  `crt_branch` call) -- a real compiler/ABI difference, not an emulator
  defect.

Full breakdown and discussion in `results/crosscheck.md`, which states
plainly that this is this project's substitute for physical hardware
testing, not equivalent to one -- neither emulator models cycle-accurate
timing, real multi-bit-upset physics, or ECC/parity hardware.

## Task F: risk model

`analysis/risk_model.py` implements the full chain requested, not just
P(exploitable|released):

```
lambda = N_sign_per_year * P(fault during one signing)
                          * P(released invalid | fault)
                          * P(exploitable | released invalid)
P(fault during one signing) = r * (t_sign_seconds / 86400) * b_bits
P_mission(Y years) = 1 - exp(-lambda * Y)
```

### What is measured vs. assumed vs. cited, explicitly

| Quantity | Status | Source |
|---|---|---|
| `r` (SEU rate), LEO | **MEASURED** | `data/radiation/seu_rates.csv`: Ladbury et al. 2013 (NEPP), Bentoutou et al. 2008 (abstract only). low=1.304e-7, typ=4.657e-7, high=1.0e-6 upsets/bit/day |
| `r`, GEO | **MODELED** | SPENVIS tool output (`SPENVIS2026_GEO` row), 4.5739e-3 upsets/bit/day, single point, no range available |
| `r`, LUNAR | **MODELED** | SPENVIS tool output (`SPENVIS2026_LUNAR` row, free-space proxy, geomagnetic shielding off), 4.6004e-3 upsets/bit/day, single point |
| `N_sign_per_year` | **ASSUMPTION** (stated as such in `workload.csv` itself) | rows S1/S2/S3: low=1e3, typ=1e5, high=1e7 -- no published on-board satellite signing-rate figure was found (row W5, NOT FOUND) |
| `b_bits` | **ASSUMPTION** (this project's own engineering estimate) | Defined as total live/sensitive state (key + nonce/masking-vector + in-flight intermediates): RSA-CRT 7168 bits (p,q,dp,dq,qinv,s1,s2 x ~1024 bits), ECDSA 1024 bits (d,k,r,s x 256), Ed25519 1280 bits (a,prefix,r,R,S x 256), ML-DSA-44 24576 bits (masking vector y dominates: l=4 x n=256 x ~18-bit gamma1, plus s1/s2) |
| `t_sign` | **CITED**, real published Cortex-M4-class benchmarks, verified via web-fetch (see citations in `analysis/risk_model.py`'s comments) | RSA-2048 "private" op 1.349s and ECDSA-P256 sign 0.387s: mbed TLS benchmark-example README terminal output, FRDM-K64F board (board/clock NOT independently confirmed on that page -- limitation stated); Ed25519 sign 240,000 cycles: Owens, El Khatib, Bisheh-Niasar, Azarderakhsh, Mozaffari Kermani, "Efficient and Side-Channel Resistant Ed25519 on ARM Cortex-M4", SSH-SoC @ DAC 2023 (assembly-optimized -- this project's actual libsodium ref10 reference C would be slower; no ref10-specific Cortex-M4 figure found, reported as a lower bound); ML-DSA-44 sign 60.333ms: wolfSSL, "Updated Post-Quantum Benchmarks for ML-KEM and ML-DSA on STM32" (2025), NUCLEO-F439ZI board @ 168MHz, ML-DSA specifically confirmed NOT using assembly ("well constructed C code", comparable to PQClean clean) |
| clock speed (for converting Ed25519's cycle count to seconds) | **ASSUMPTION** | 180 MHz, citing a real flown CubeSat OBC family (EnduroSat OBC, Cortex-M4, rated up to 180 MHz, satsearch.co); NOT the same clock as the RSA/ECDSA/ML-DSA sources' own boards (120/168 MHz) -- a real cross-source inconsistency, stated plainly, not hidden, and small (<1.5x) next to the model's other order-of-magnitude uncertainties |
| `P(released invalid \| fault)` | **MEASURED**, read live from campaign CSVs | RSA-CRT 401/2000 (`task_c2a_rsa_campaign.csv`); ECDSA 3/200, Ed25519 40/200, ML-DSA 27/200 (combined `task_c_campaign.csv` + `task_c2_qemu_campaign.csv`) |
| `P(exploitable \| released invalid)` | **MEASURED** where possible, **NOT MEASURABLE** reported honestly otherwise | RSA-CRT 386/401 (96.3%); Ed25519 0/40; ECDSA 0/8 (same-r precondition only -- does NOT cover the lattice attack, see below); ML-DSA: NOT MEASURABLE (FIPS 204 signature-unpacking gap, same as Task D1) |

### Headline result

At the **typical** SEU-rate x typical-signing-rate (1e5 sig/yr) scenario:
RSA-CRT's modeled lambda is **9.88/year in GEO** and **9.94/year in
LUNAR** orbit (vs. 1.0e-3/year in LEO, where the SEU rate is ~4 orders of
magnitude lower) -- meaning, under this project's stated assumptions, a
GEO/LUNAR satellite signing 1e5 times a year with this toy-scale RSA-CRT
implementation's measured exploit rate would be expected to leak its key
via a natural radiation fault roughly 10 times EVERY YEAR. ECDSA and
Ed25519's measured lambda is 0 (their real random-fault campaigns found
no exploitable precondition at all -- see Task D2); ML-DSA's lambda is
NOT MEASURABLE.

**Caveat, stated plainly**: RSA-CRT's `P(released invalid|fault)` and
`P(exploitable|released invalid)` were measured on this project's
REDUCED-SIZE (~15-bit prime) demonstration key (Phase 1's documented
scope limitation), while `b_bits` and `t_sign` use REAL RSA-2048 figures
-- i.e. the conditional-probability inputs come from the toy
implementation (a reasonable proxy, since Boneh-DeMillo-Lipton's argument
is modulus-size-independent) while the exposure-time/exposed-bits inputs
reflect what a REAL satellite would actually run. This mixing is
intentional and stated here, not hidden.

### ECDSA, handled separately (as instructed)

ECDSA's HNP lattice attack needs **K** biased signatures, not a single
fault, so it is NOT folded into the lambda formula as a Poisson rare
event. Instead, `results/risk_model.csv` reports, per bias level (from
the real sweep in `results/raw/task_c2c_ecdsa_lattice_sweep.csv`), the
expected TIME to accumulate K signatures at each signing-rate scenario --
an explicitly TARGETED-fault model (an attacker who can reliably induce
the stated nonce bias on demand), bounded only by signing frequency, not
by a measured natural SEU rate (this project's random campaigns measured
0 naturally nonce-biased signatures, so there is no natural rate to plug
in). Example: at bias=64 bits (K=10 signatures) and a typical 1e5
sig/year workload, the time to accumulate 10 signatures is ~0.0008 years
(~7 hours) -- i.e., if the targeted fault is achievable at all, ECDSA's
exposure is bounded only by how often the device signs, not by waiting
for rare radiation events. ECDSA's SEPARATE natural-random-fault lambda
(measured 0/8, same-r precondition only) is also reported in the main
table for completeness, clearly labeled as covering only that narrower
precondition, not the lattice attack.

### Why `rate unavailable` never appears

Every orbit in `data/radiation/seu_rates.csv` that this project uses
(LEO, GEO, LUNAR) has at least one real measured or modeled rate; no
orbit was skipped for lacking one.

## Task H (partial): figures

`paper/figures/make_figures.py` builds, directly from
`results/risk_model.csv` and the campaign CSVs (no hand-typed numbers):

- `fig1_risk_table.png` / `fig1_risk_table_source.csv`: orbit x algorithm
  lambda heatmap at the typical scenario.
- `fig2_exploitable_fraction.png` / `fig2_exploitable_fraction_source.csv`:
  per-algorithm P(exploitable|released invalid) bar chart with 95% Wilson
  CIs, ML-DSA shown as "not measurable."

## NOT FOUND / explicitly not done

- No real measured RSA-CRT (or any algorithm's) fault-exploit rate exists
  for a FULL-SIZE (2048-bit) key under an actual fault campaign in this
  project -- the exploit-rate measurement remains on the toy key; this is
  carried forward from Phase 1's stated scope limitation, not newly
  introduced.
- No independently-confirmed clock speed or mbed TLS version for the
  FRDM-K64F RSA-2048/ECDSA benchmark source; the page states the numbers
  as illustrative terminal output, not as a formally reported, versioned
  benchmark result -- used anyway as the best available real figure,
  with this caveat stated.
- No ref10-specific (libsodium's actual, unoptimized reference C)
  Cortex-M4 cycle count for Ed25519 signing was found; the Owens et al.
  assembly-optimized figure is used as a lower-bound estimate instead.
- ML-DSA's `P(exploitable|released invalid)` remains NOT MEASURABLE
  (FIPS 204 signature/secret-key unpacking not implemented -- same gap
  noted in Task D1/D2/C2).
- Task H's remaining figures/tables beyond these two core ones (full
  paper figure set) are out of scope for this pass, per the task's
  "partial" label.

## No manual action needed

Task E/F required no new sudo/account/manual step.

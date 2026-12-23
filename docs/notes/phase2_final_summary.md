# Phase 2 final summary -- Tasks G (countermeasures, risk framing), H (figures), I (reproducibility)

This closes out Phase 2's RQ3 (countermeasures) and RQ2 (risk) work. See
`docs/notes/phase2_taskEF_summary.md` for the earlier Task E/F summary
(cross-check, the original risk model), which this document does not
repeat.

## Task G1: RSA-CRT countermeasures (measured, not assumed)

Replayed the real 2000-trial Task C2a fault campaign under three
countermeasures (`analysis/countermeasures.py` -> `results/countermeasures.csv`,
`results/countermeasures_findings.md`):

| Countermeasure | Residual P(exploitable\|fault) | Overhead |
|---|---|---|
| baseline | 386/2000 = 19.3% | -- |
| verify-before-release | 0/2000 (spot-checked against the real compiled function) | 31.8% extra instructions (measured) |
| redundant computation | 0/2000 | 100% extra instructions (measured) |
| simulated SEC ECC memory | 386/2000 -- **identical to baseline** | 18.75% extra memory bits (analytical) |

The ECC-memory result is not a bug: this project's own Task C2a campaign
already found every exploitable outcome came from a register fault, not
a memory fault, so ECC memory (which protects memory, not CPU registers)
has nothing to correct in this particular implementation/campaign. A
genuine, implementation-dependent finding, stated as such.

## Task G2: risk framing + sensitivity

`analysis/risk_framing.py` reframes Task F's risk model per the
instruction to lead with an assumption-light quantity:

- **Primary (assumption-light)**: `results/risk_primary.csv` --
  per-signature (per-fault) exploitable probability, needing no SEU
  rate/workload/b_bits assumption: RSA-CRT 19.3% (measured), ECDSA/
  Ed25519 ~0% (measured, same-r precondition only for ECDSA), ML-DSA
  NOT MEASURABLE.
- **Banded (assumption-dependent)**: `results/risk_banded.csv` --
  lambda/year and 3yr/5yr exposure collapsed to one low/typical/high band
  per orbit x algorithm, each row explicitly flagged
  "assumption_dependent: YES" with the reason (workload ASSUMPTION;
  GEO/LUNAR rate MODELED).
- **Sensitivity**: `results/sensitivity.csv` (108 rows) -- lambda and 5yr
  exposure swept over N_sign/year (1e2-1e8) and b_bits (0.25x-4x the
  stated baseline), independently, per orbit x algorithm.
- **Ryan et al. comparison**: Ryan, He, Sullivan, Heninger, "Passive SSH
  Key Compromise via Lattices," CCS 2023 (eprint 2023/1711), confirmed
  directly from the paper's own Section 4.2.1 (PDF read in full): of
  1,248,108,063 real RSA SSH signatures observed in their internet-wide
  scan, 593,671 failed to validate and 4,962 of those were exploitable
  via their lattice attack (189 unique RSA key pairs recovered) -- an
  exact per-signature rate of 4962/1248108063 = **3.976e-6** (the paper's
  own number, not the commonly paraphrased "roughly one in a million,"
  which this project's own earlier citation of this paper, in Task C2's
  summary, had used loosely). This project's modeled RSA-CRT
  per-signature exploit rate is **~25x higher in GEO/LUNAR** (consistent
  with much higher space radiation than Ryan et al.'s Earth-based
  observation), but **~400x lower in LEO** using the measured LEO SEU
  rate alone -- both reported, not just the one that confirms the
  expected narrative. The LEO result is explainable: Ryan et al.'s
  real-world rate aggregates ALL causes of SSH signature faults on
  real Earth devices (their own paper attributes most observed faults to
  permanent hardware defects in specific vendor firmware, not transient
  radiation events), so it is not a pure cosmic-ray-only rate, while this
  project's LEO figure uses ONLY the measured cosmic-ray SEU rate --
  comparing a narrow single-cause rate (LEO SEUs only) against a broad
  all-causes rate (Ryan et al.) is expected to sometimes go either way;
  the GEO/LUNAR comparison is the cleaner "higher space radiation -> higher
  rate" case the task's instruction asked for.

## Task H (finish): two more figures

`paper/figures/make_figures.py` adds:

- `fig3_countermeasure_comparison.png` / `..._source.csv`: residual
  exploitability and overhead across the four countermeasure rows,
  including the ECC-memory-equals-baseline result shown visually.
- `fig4_risk_sensitivity.png` / `..._source.csv`: log-log lambda vs
  N_sign/year and vs b_bits multiplier, GEO orbit, per algorithm.

All four figures (this pass's two plus Task H-partial's original two)
save their exact source data as a CSV alongside the PNG -- no hand-typed
numbers anywhere in `paper/figures/`.

## Task I: reproducibility

`run_all.sh` regenerates every analysis result and figure from the
already-committed raw campaign CSVs in `results/raw/`, pure Python via
the Windows venv, in a few seconds -- verified to reproduce byte-identical
output (no `git status` diff after running it fresh). `--with-raw-campaigns`
additionally re-runs the Unicorn-based campaigns directly and prints the
exact WSL commands for the three QEMU-ARM/`fpylll`-based campaigns (which
need a separate WSL shell this script cannot assume is configured, so
they are not auto-invoked). README.md documents the one-time WSL/Ubuntu
package install (`qemu-user`, `gcc-arm-linux-gnueabihf`, `gdb-multiarch`,
`python3-fpylll`) and both reproduction paths.

## All assumptions, modeled-vs-measured labels, and NOT FOUND items (consolidated)

| Item | Status | Where |
|---|---|---|
| LEO SEU rate (low/typ/high) | MEASURED | Ladbury 2013, Bentoutou 2008 (abstract only); `data/radiation/seu_rates.csv` |
| GEO, LUNAR SEU rate | MODELED (SPENVIS), single point, no range | same CSV |
| N_sign/year (low/typ/high) | ASSUMPTION (no published figure found, NOT FOUND) | `data/workload/workload.csv` rows S1/S2/S3 |
| b_bits per algorithm | ASSUMPTION (this project's own engineering estimate) | `analysis/risk_model.py` comments |
| t_sign (RSA-CRT, ECDSA) | CITED, but source gives no confirmed board/clock speed, numbers framed as "example output" in the README -- weaker citation, stated plainly | mbed TLS benchmark-example README, FRDM-K64F |
| t_sign (Ed25519) | CITED, assembly-optimized (lower bound vs. this project's unoptimized libsodium ref10 target) | Owens et al., SSH-SoC @ DAC 2023 |
| t_sign (ML-DSA-44) | CITED, confirmed board/clock, confirmed unoptimized C | wolfSSL blog, NUCLEO-F439ZI @ 168MHz |
| Clock-speed assumption (180MHz) | ASSUMPTION, cited to a real flown CubeSat OBC family | EnduroSat OBC product page (satsearch.co) -- not independently re-verified via subagent this pass |
| P(released invalid\|fault) per algorithm | MEASURED, read live from campaign CSVs | Task C/C2/C2a |
| P(exploitable\|released invalid): RSA-CRT, Ed25519, ECDSA (same-r only) | MEASURED | Task C2a, D, D2 |
| P(exploitable\|released invalid): ML-DSA-44 | NOT MEASURABLE (FIPS 204 signature-unpacking not implemented) | Task D1/D2/C2 |
| ECDSA lattice attack's natural-fault rate (for the K-biased model) | NOT MEASURED (0 naturally-biased signatures observed); modeled only under an explicit TARGETED-fault assumption | `results/risk_model.csv`, `k_biased_targeted` rows |
| RSA-CRT's measured conditional probabilities use a REDUCED-SIZE (~15-bit prime) demo key, while b_bits/t_sign use REAL RSA-2048 figures | Stated mixing, intentional | `docs/notes/phase2_taskEF_summary.md` |
| Ryan et al. per-signature rate | MEASURED (their paper), confirmed directly from the PDF this session | `analysis/risk_framing.py` |

## Open items / future work (not attempted this pass)

- A full-size (2048-bit) RSA-CRT fault campaign (this project's exploit
  rate remains measured only on the toy key).
- A better-sourced, clock-speed-confirmed RSA-2048/ECDSA-P256 Cortex-M4
  cycle-count citation (the mbed TLS source's board/clock is not
  independently confirmed on its own page).
- A natural (non-targeted) measurement of ECDSA's nonce-bias rate under
  real random faults (the current K-biased model is explicitly a
  targeted-fault scenario).
- ML-DSA-44 signature/secret-key unpacking, which would unlock a
  measured (not NOT-MEASURABLE) P(exploitable|released invalid) for it.
- A second, independent RSA-CRT countermeasure replay on the Task E QEMU
  target (which DOES spill the live intermediate to memory under its
  different compiler/ABI) -- would show ECC memory providing a real,
  nonzero measured benefit there, unlike on the Unicorn target.

## No manual action needed

Task G/H/I required no new sudo/account/manual step beyond what was
already requested and granted earlier in this project (WSL, `qemu-user`,
`gcc-arm-linux-gnueabihf`, `gdb-multiarch`, `python3-fpylll`).

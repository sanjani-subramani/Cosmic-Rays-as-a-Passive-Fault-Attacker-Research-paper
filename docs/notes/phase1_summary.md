# Phase 1 Summary

## What was done
**A. Repo setup.** Connected this folder to the existing GitHub repo as `origin`, confirmed it was empty, pushed the agreed directory structure, README, MIT LICENSE, and `.gitignore`.

**B. Literature review.** Searched IEEE/ACM/arXiv/ePrint/NDSS-adjacent sources with 9 query groups (see `docs/literature/related_work.md` for the log). Verified title/authors/year/venue for every cited paper by opening its own page (publisher, Crossref, arXiv, ePrint, or conference site), and read full PDF text (not just abstracts) for the three papers you specifically asked me to find: Feretzakis & Papaspyridis (arXiv 2612.08803), Willbold et al. "Space RADSIM" (IEEE S&P 2025), and Thummala, Rice, Falco "Why is Space Cybersecurity Unique?" (NDSS SpaceSec 2026). Corrected one author-name error from search snippets along the way (Eric **Rice**, not "Race"). Verdict reached and written up: **no existing paper measures radiation-induced signing-key leakage for satellites**, with the Feretzakis paper as the closest (and itself stating it did not measure radiation or mission rates).

**C. Radiation data.** Built `data/radiation/seu_rates.csv` from sources I could actually open and read (NASA NEPP "Ladbury 2013" report, read in full; Bentoutou & Djaifri 2008 abstract). Could not get numeric rates for Flying Laptop (paywalled) or GEO/lunar orbit (no measured source found) — these are marked `NOT FOUND` in the CSV, not guessed. Wrote detailed, step-by-step manual instructions for you to register for and run SPENVIS, CREME96 and OMERE, and to get the paywalled papers via VIT's library access.

**D. Workload data.** Searched for how often satellites sign anything. Found the CCSDS space-link-security standard (SDLS) itself uses **symmetric MACs, not digital signatures** — read the whole 74-page Blue Book PDF to confirm this (important finding, see below). The only concrete on-board-signing example found is a Sandia SmallSat 2022 concept slide deck (sign every captured image), with no rate given. **No published signatures-per-year figure exists** in what I could find; `data/workload/workload.csv` records this honestly and adds clearly-labelled assumption values (not data) for a sensitivity sweep.

**E. Tool setup.** Python 3.12 venv with unicorn, capstone, pycryptodome, numpy, pandas, matplotlib, pypdf, pyelftools. `arm-none-eabi-gcc` via winget downloaded but its installer needs a GUI click this session can't give; used `ziglang` (bundled Clang/LLVM) as a working ARM Cortex-M cross-compiler instead — verified it produces clean Thumb object code with no undefined runtime-helper symbols. SageMath not installed (no simple pip package on Windows); not needed for Phase 1's gcd-based attack.

**F. Positive control.** Wrote a from-scratch (not mbedTLS-derived) RSA-CRT signer in C, compiled for Cortex-M3/Thumb, loaded into Unicorn, with a harness that flips one bit of a CRT branch result between the two branch computations and the combination step. Ran the Bellcore `gcd` attack on the resulting faulty signature: **recovered the exact private key** (p, q, d) from one faulty signature alone. Verified the `verify_before_release` countermeasure independently blocks that same faulty signature. Swept all 15 bit positions x both CRT branches: **30/30 exploitable**. Full writeup and exact reproduce commands in `results/phase1_positive_control.md`.

## NOT FOUND (honest gaps — flagged throughout the data files, not hidden)
- Measured in-orbit SEU rate for GEO orbit.
- Measured in-orbit SEU rate for lunar/cislunar orbit.
- SEU cross-section for any ARM Cortex-M SRAM specifically (ground test data).
- Flying Laptop satellite's actual SEU rate (paper is paywalled).
- Any published figure for how many digital signatures a real satellite generates per day/year.

## What you must do manually (all instructions are in the relevant README)
1. **SPENVIS / CREME96 / OMERE** — register for free accounts and run the GEO/lunar/LEO SEU-rate models with 2.5 mm Al shielding (`data/radiation/README.md` has step-by-step menus). I cannot register accounts for you.
2. **Flying Laptop and Bentoutou papers** — download via VIT's library/Elsevier/IEEE subscription and send me the PDFs so I can extract the actual rates (`data/radiation/README.md`).
3. (Optional) Run `winget install --id Arm.ArmGnuToolchain -e` yourself and click through the installer if you want the official `arm-none-eabi-gcc` instead of the `ziglang` fallback (`docs/notes/setup.md`).

## Risks found (tell your advisor / consider before Phase 2)
1. **Novelty risk is medium-high.** arXiv:2612.08803 (Dec 2026, "Fault Limits of Key-Bound Masked Publication for ML-DSA-44") is very recent and adjacent — it studies ML-DSA fault leakage on emulated ARM, though explicitly not with orbit radiation rates. We must cite and clearly differentiate (RQ2's mission-rate quantification is still open; our paper also compares RSA/ECDSA/EdDSA/ML-DSA together, which it does not).
2. **Workload assumption risk.** The standard space data-link security protocol (CCSDS SDLS) does not use digital signatures at all — it uses MACs. The paper's threat model must clearly scope itself to satellites that DO sign (image attestation, firmware integrity, PKI/cert operations, OSNMA-like schemes), and reviewers may push back on how common that is. We have no published signatures/year figure, so RQ2 should be reported as a function of signing rate (sensitivity curve) rather than one fixed number, until/unless a better source turns up.
3. **Scale risk.** The positive control uses a ~30-bit toy RSA modulus, not RSA-2048, for engineering feasibility. This needs a real bignum library in Phase 2 (we'll use mbedTLS's bignum module and cite it).
4. **LEO rate data is old and possibly non-representative.** XTE (1996-2002) is 23° inclination — low cosmic-ray exposure, trapped-proton dominated — not representative of a 500 km sun-synchronous orbit (high inclination, more GCR exposure) that a typical CubeSat mission would fly. Alsat-1's rate (1e-6/bit/day) is from 1990s-era commercial memory.
5. **ARM toolchain substitution.** We used Clang (via ziglang) rather than arm-none-eabi-gcc. Functionally equivalent for this phase (verified: clean compile, no undefined symbols, correct results vs. Python reference), but worth noting exactly in any "Methods" / reproducibility section.

## Everything committed and pushed
All of A-F above is committed to `main` and pushed to the existing GitHub repo. `git log` (below) shows every commit authored only as Sanjani Subramani <sanjanisubbu07@gmail.com> — no Claude/AI mentions, no co-author trailers.

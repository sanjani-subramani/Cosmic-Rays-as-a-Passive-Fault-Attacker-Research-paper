# RSA-CRT countermeasures: measured residual exploitability and overhead

Replayed on the real 2000-trial Task C2a campaign (`results\raw\task_c2a_rsa_campaign.csv`), seed 2024, 401/2000 released invalid at baseline, 386/401 of those exploitable (96.3%, matching Task C2a).

| Countermeasure | Residual P(exploitable \| fault) | 95% CI | Overhead |
|---|---|---|---|
| baseline | 386/2000 = 0.1930 | [0.1763, 0.2109] | 0.00% (n/a) |
| verify_before_release | 0/2000 = 0.0000 | [0.0000, 0.0019] | 31.84% (extra instructions vs. baseline sign (2602 of 8173)) |
| redundant_computation | 0/2000 = 0.0000 | [0.0000, 0.0019] | 100.00% (extra instructions vs. baseline sign (8173 of 8173)) |
| ecc_memory | 386/2000 = 0.1930 | [0.1763, 0.2109] | 18.75% (extra bits per 32-bit protected memory word (6 check bits/32 data bits)) |

- **verify-before-release** measured 0/2000 residual exploitable (CI [0.0000,0.0019]) -- every one of the 401 originally-invalid signatures is caught by the same pow(sig,e,n)==m check. Spot-checked against the REAL compiled `verify_before_release` function (not just the Python verify_ok field) on 30 random trials: 0 mismatches. Overhead: 31.8% extra instructions (2602 of 8173), measured directly via Unicorn instruction counting -- ONE extra short public-exponent (e=11) modular exponentiation, much cheaper than the two private-exponent CRT branches it checks.
- **redundant computation** also measured 0/2000 residual exploitable -- any fault that changes the final signature value is caught by comparison against an independently recomputed correct signature; 0 trials had a fault that altered internal state but left the final output unchanged (so comparison cannot flag them, but they were never invalid anyway). Overhead: 100% (a full second signing computation), measured via Unicorn.
- **simulated single-bit ECC memory**: because ECC protects memory words, not CPU registers, this countermeasure is modeled by correcting every 'memory' fault and leaving every 'register' fault unchanged. Measured residual: 386/2000 (0.1930) vs baseline 386/2000 (0.1930) -- IDENTICAL to baseline, because this project's Task C2a campaign already found (independently of this countermeasure analysis) that every single exploitable outcome in this 2000-trial campaign came from a REGISTER fault; Unicorn's bare-metal harness's memory faults never landed on the live CRT intermediate, so none were exploitable at baseline either, and ECC memory has nothing to correct in those trials. This is a real, informative measured result (not a null one): it shows that in THIS implementation and campaign, single-bit ECC memory alone would have provided ZERO protection against the actual exploit pathway, because that pathway runs entirely through registers. (Task E's QEMU cross-check target, by contrast, DOES spill the live intermediate to a stack memory word under its different compiler/ABI, so ECC memory would measurably help THERE -- a genuine implementation-dependent result, not re-measured here since Task G1 targets the Unicorn campaign specifically.) Overhead: 6 extra check bits per 32-bit protected word (18.75%), an analytical Hamming(1950) SEC-code bound, not a software-measured figure -- this project cannot measure real ECC-controller access latency in software emulation, stated as a limitation.

## Hedged-mode result (already found, Task C2d)
ECDSA-hedged and ML-DSA-44-hedged, run twice unfaulted under qemu-arm with the SAME message/key, produce completely different signatures each time -- hedged mode structurally defeats the deterministic-retransmission precondition these attacks need, independent of any fault-detection countermeasure above. See `docs/notes/phase2_taskC2_summary.md`.

## No manual action needed
Task G1 required no new sudo/account/manual step.

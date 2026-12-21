# Cosmic Rays as a Passive Fault Attacker: Quantifying Radiation-Induced Signing-Key Leakage on Satellites

**Team**
- Sanjani Subramani (24BCE1867)
- Skandan (24BCE1807)

VIT Chennai, B.Tech CSE.

## Summary
Space radiation causes single-event upsets (SEUs), i.e. random bit flips in memory and registers. If a bit flips while a satellite is computing a digital signature, the faulty signature can reveal the private signing key (Bellcore attack on RSA-CRT, nonce faults on ECDSA/EdDSA, fault attacks on ML-DSA). A passive ground observer who simply records the signed messages could then recover the key. This project measures (RQ1) which signature schemes leak from a single fault and where, (RQ2) how likely a key-leaking signature is per year in LEO, GEO and lunar orbit using published SEU rates, and (RQ3) the cost and effectiveness of countermeasures (verify-before-release, redundant computation, ECC memory). Everything is software-only and runs on a laptop.

## Repository layout
`docs/` literature and notes | `data/radiation/` SEU rates | `data/workload/` signing frequency | `targets/` signing code | `harness/` fault injector | `attacks/` key recovery | `analysis/` | `paper/` | `results/`

## How to reproduce
Phase 1 positive control: see `results/phase1_positive_control.md`. Full reproduction steps: to be completed in later phases.

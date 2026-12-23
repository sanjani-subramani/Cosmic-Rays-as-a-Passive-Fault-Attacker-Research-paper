# Cosmic Rays as a Passive Fault Attacker: Quantifying Radiation-Induced Signing-Key Leakage on Satellites

**Team**
- Sanjani Subramani (24BCE1867)
- Skandan (24BCE1807)

VIT Chennai, B.Tech CSE.

## Summary
Space radiation causes single-event upsets (SEUs), i.e. random bit flips in memory and registers. If a bit flips while a satellite is computing a digital signature, the faulty signature can reveal the private signing key (Bellcore attack on RSA-CRT, nonce faults on ECDSA/EdDSA, fault attacks on ML-DSA). A passive ground observer who simply records the signed messages could then recover the key. This project measures (RQ1) which signature schemes leak from a single fault and where, (RQ2) how likely a key-leaking signature is per year in LEO, GEO and lunar orbit using published SEU rates, and (RQ3) the cost and effectiveness of countermeasures (verify-before-release, redundant computation, ECC memory). Everything is software-only and runs on a laptop.

## Repository layout
`docs/` literature and notes | `data/radiation/` SEU rates | `data/workload/` signing frequency | `targets/` signing code | `harness/` fault injector | `attacks/` key recovery | `analysis/` | `paper/` | `results/`

## Reproducing this project

**Environment**: Windows 11, with a Python 3.12 venv at `.venv/` (packages
pinned in `requirements.txt`: Unicorn, pycryptodome, matplotlib, etc.) and
WSL (Ubuntu) for everything that needs a real ARM-Linux toolchain,
QEMU-ARM, or `fpylll` (none of which are available on native Windows
Python).

### One-time WSL setup (only needed to regenerate raw campaign data)

```
wsl --install -d Ubuntu          # if WSL/Ubuntu is not already installed
wsl -d Ubuntu -- sudo apt update
wsl -d Ubuntu -- sudo apt install -y qemu-user qemu-user-binfmt \
    gcc-arm-linux-gnueabihf gdb-multiarch binutils-arm-linux-gnueabihf \
    python3-fpylll
```

### Fast path: regenerate all results/figures from the committed raw data

No WSL needed -- this is pure Python, a few seconds:

```
./run_all.sh
```

This re-runs `analysis/risk_model.py`, `analysis/countermeasures.py`,
`analysis/risk_framing.py` and `paper/figures/make_figures.py` against the
raw campaign CSVs already committed in `results/raw/`, regenerating every
other results file and figure. Verified to reproduce byte-identical
output (`git status` shows no diff after running it).

### Full path: also regenerate the raw campaign data itself

```
./run_all.sh --with-raw-campaigns
```

This additionally re-runs the Unicorn-based campaigns (pure Python, no
WSL: `harness/campaign_c2a_rsa.py`, `harness/apply_attacks_to_campaign.py`,
`harness/apply_attacks_to_campaign_c2.py`). The QEMU-ARM-based campaigns
(`harness/qemu_inject.py`, `harness/qemu_inject_c2.py`,
`harness/qemu_inject_rsa_crosscheck.py`) and the `fpylll`-based ECDSA
lattice sweep (`harness/campaign_c2c_ecdsa_lattice.py`) **need WSL** and
are not run automatically by the script (it prints the exact `wsl -d
Ubuntu -- bash -c '...'` command for each instead) -- these are slow
(the widest QEMU campaign is 500 trials, several minutes) and their
output already matches the random seeds hardcoded in each script, so
re-running them should reproduce the committed `results/raw/*.csv` files
exactly, modulo platform-dependent emulator version differences.

### Phase 1

Phase 1's positive control (Bellcore attack on RSA-CRT, Unicorn, bare-metal
Cortex-M): see `results/phase1_positive_control.md`.

#!/usr/bin/env bash
# run_all.sh -- Phase 2 Task I: reproducibility.
#
# Regenerates every analysis result and figure in results/ and
# paper/figures/ from the raw campaign data already committed in
# results/raw/. This is the FAST, default path: pure Python (the
# project's Windows venv), no WSL/QEMU needed, runs in well under a
# minute.
#
# The raw campaign data itself (results/raw/*.csv) was collected by
# running the harness/*.py scripts against real emulators (Unicorn,
# pure Python, and QEMU-ARM + gdb-multiarch, which need WSL on Windows).
# That data collection is SLOW (the widest QEMU campaigns take minutes)
# and already committed to the repo, so it does not re-run by default.
# Pass --with-raw-campaigns to also regenerate results/raw/*.csv from
# scratch; see the WSL setup section below first.
#
# Usage (from the repo root, Git Bash / WSL / any POSIX shell):
#   ./run_all.sh                     # analysis + figures only (fast, default)
#   ./run_all.sh --with-raw-campaigns  # also re-run all fault campaigns (slow, needs WSL)
#
# See README.md "Reproducing this project" for the one-time WSL/QEMU
# setup needed for --with-raw-campaigns, and for which specific steps
# need WSL vs. plain Windows Python.

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

PY=".venv/Scripts/python.exe"
if [ ! -x "$PY" ]; then
  PY="python3"   # fallback for a non-Windows / non-venv environment
fi

WITH_RAW=0
for arg in "$@"; do
  if [ "$arg" = "--with-raw-campaigns" ]; then
    WITH_RAW=1
  fi
done

echo "=== run_all.sh: Phase 2 full reproduction ==="
echo "Python: $PY"
echo "Raw-campaign regeneration: $([ $WITH_RAW -eq 1 ] && echo YES || echo "NO (pass --with-raw-campaigns to enable)")"
echo

if [ $WITH_RAW -eq 1 ]; then
  echo "--- [RAW 1/7] RSA-CRT Unicorn campaign (Task C2a; pure Python, no WSL) ---"
  "$PY" harness/campaign_c2a_rsa.py

  echo "--- [RAW 2/7] ECDSA HNP lattice sweep (Task C2c; NEEDS WSL: python3-fpylll) ---"
  echo "    Run this one under WSL instead:"
  echo "      wsl -d Ubuntu -- bash -c 'cd \$(wslpath \"$(pwd -W 2>/dev/null || pwd)\") && python3 harness/campaign_c2c_ecdsa_lattice.py'"
  echo "    (skipped here automatically -- see README.md for the exact WSL command)"

  echo "--- [RAW 3/7] QEMU-ARM campaign, Task C targets (NEEDS WSL: qemu-arm, gdb-multiarch) ---"
  echo "    wsl -d Ubuntu -- bash -c 'cd <repo, via wslpath> && python3 harness/qemu_inject.py'"
  echo "    (skipped here automatically -- see README.md for the exact WSL command)"

  echo "--- [RAW 4/7] QEMU-ARM widened campaign, Task C2b (NEEDS WSL) ---"
  echo "    wsl -d Ubuntu -- bash -c 'cd <repo, via wslpath> && python3 harness/qemu_inject_c2.py'"
  echo "    (skipped here automatically -- see README.md for the exact WSL command)"

  echo "--- [RAW 5/7] QEMU-ARM RSA-CRT cross-check campaign, Task E (NEEDS WSL) ---"
  echo "    wsl -d Ubuntu -- bash -c 'cd <repo, via wslpath> && python3 harness/qemu_inject_rsa_crosscheck.py 300'"
  echo "    (skipped here automatically -- see README.md for the exact WSL command)"

  echo "--- [RAW 6/7] Apply attacks to Task C campaign (pure Python, no WSL) ---"
  "$PY" harness/apply_attacks_to_campaign.py

  echo "--- [RAW 7/7] Apply attacks to Task C2 campaign (pure Python, no WSL) ---"
  "$PY" harness/apply_attacks_to_campaign_c2.py

  echo
  echo "NOTE: the three WSL-only steps above print the exact command but do"
  echo "NOT run automatically from this script, because WSL is a separate"
  echo "shell this script cannot assume is configured. Run each printed"
  echo "command yourself (from Git Bash or PowerShell on Windows) if you"
  echo "want to fully regenerate the QEMU-based raw campaign files; this"
  echo "is the one manual step reproducibility requires on Windows."
  echo
fi

echo "--- [1/5] Task F: key-exposure risk model (per orbit x algorithm) ---"
"$PY" analysis/risk_model.py

echo "--- [2/5] Task G1: RSA-CRT countermeasures ---"
"$PY" analysis/countermeasures.py

echo "--- [3/5] Task G2: risk framing (primary quantity, banded summary, sensitivity) ---"
"$PY" analysis/risk_framing.py

echo "--- [4/5] Task H: figures (risk table, exploitable fraction, countermeasures, sensitivity) ---"
"$PY" paper/figures/make_figures.py

echo "--- [5/5] Done. ---"
echo
echo "Outputs regenerated:"
echo "  results/risk_model.csv, results/risk_primary.csv, results/risk_banded.csv,"
echo "  results/sensitivity.csv, results/countermeasures.csv,"
echo "  results/countermeasures_findings.md,"
echo "  paper/figures/fig{1,2,3,4}_*.png and their *_source.csv files."

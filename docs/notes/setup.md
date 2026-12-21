# Phase 1 tool setup (Windows 11, this laptop)

## What's installed and how
1. **Python 3.12.9** — already present on this machine (`C:\Users\sanja\AppData\Local\Programs\Python\Python312`).
2. **Virtual environment**: `.venv/` in the repo root (gitignored). Created with:
   ```
   python -m venv .venv
   ```
3. **Python packages** (see `requirements.txt`): installed with
   ```
   .venv\Scripts\python -m pip install unicorn capstone pycryptodome numpy pandas matplotlib pypdf ziglang
   ```
   - `unicorn` — CPU emulator (runs the compiled ARM signing code).
   - `capstone` — disassembler, used by the fault harness to identify instructions/registers.
   - `pycryptodome` — RSA/number-theory helpers for the Bellcore attack.
   - `numpy`, `pandas`, `matplotlib` — analysis/plots for later phases.
   - `pypdf` — used to extract text from literature PDFs during the literature review.
   - `ziglang` — **ARM cross-compiler substitute** (see below).

## ARM cross-compiler: what happened and the fallback actually used
The task asked for `arm-none-eabi-gcc` (or a clang ARM target). I tried both:
- `winget install Arm.ArmGnuToolchain` downloaded the official Arm GNU Toolchain installer (NSIS/.exe, ~78 MB) successfully, but the installer needs a GUI confirmation dialog that this automated session cannot click through (installer execution was blocked: "operation was canceled by the user"). **If you want the official toolchain**, run this yourself:
  ```powershell
  winget install --id Arm.ArmGnuToolchain -e
  ```
  Accept any prompts; it installs to `C:\Program Files (x86)\Arm GNU Toolchain arm-none-eabi\<version>\bin` by default. Tell me the path afterward and I will point the build scripts at it.
- **Fallback that works today, no install dialog needed**: `pip install ziglang` bundles a full Clang/LLVM toolchain that can target ARM Cortex-M directly. Verified with:
  ```
  python -m ziglang cc -target thumb-freestanding-eabi -mcpu=cortex_m3 -Os -c file.c -o file.o
  ```
  This produced a valid Thumb object file. **This is what `targets/` and `harness/` actually use in Phase 1.** It is a legitimate, documented Clang target triple, not a hack, but note it for the paper's reproducibility section as "Clang/LLVM (via ziglang) targeting thumbv7m-none-eabi" rather than "arm-none-eabi-gcc", in case a reviewer checks exact compiler provenance.

## SageMath
Not installed. `which sage` found nothing, and SageMath's Windows install is a large WSL/Docker-based affair, not a simple pip package, so I did not attempt it inside this automated session (it would need you to confirm a WSL/Docker install).
**Alternative used instead**: Python's built-in `math.gcd` plus `pycryptodome`'s `Crypto.Util.number` for RSA math. These cover everything Phase 1's Bellcore attack needs (computing `gcd(S^e - M, N)` to factor `N`). If a later phase needs lattice reduction (e.g. for the SSH-paper-style attack or ECDSA nonce-lattice attacks), we will need either SageMath or a Python LLL library (`fpylll`); flagging this now as a dependency to revisit.

## If you want the official arm-none-eabi-gcc later
```powershell
winget install --id Arm.ArmGnuToolchain -e --accept-package-agreements --accept-source-agreements
```
Then add its `bin` folder to PATH, and tell me; the harness's compile step (`targets/build.py`) checks for `arm-none-eabi-gcc` first and falls back to `ziglang` automatically.

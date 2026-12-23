#!/usr/bin/env python3
"""QEMU-ARM + GDB single-bit-flip fault injector (Phase 2, Task C).

Targets real ARM Linux (armhf) binaries, built from tools/arm_targets/*.c,
of the three signing implementations from Task B:
  - ECDSA P-256 (TF-PSA-Crypto / Mbed TLS), deterministic and hedged
  - Ed25519 (libsodium ref10), deterministic only
  - ML-DSA-44 (PQClean clean), deterministic (FIPS 204 rnd=0) and hedged

Each binary performs exactly one sign + self-verify of a fixed message with
a fixed key, then prints the signature and a VERIFY result, then exits.

Fault model (see docs/notes/fault_model.md): one run under qemu-arm user-mode
emulation is paused by gdb-multiarch at the entry of the real signing
function (symbol breakpoint), single-stepped a random number of instructions
into that function, then exactly one bit of one general-purpose register
(r0-r12, sp, or lr) is flipped, and execution is resumed to completion.

This script must run under WSL/Linux (qemu-arm and gdb-multiarch are Linux
tools; they are not available for Windows). Run it as:
    wsl -d Ubuntu -- python3 harness/qemu_inject.py [n_trials_per_target]

Output: results/raw/task_c_campaign.csv (one row per trial).
"""
import subprocess
import time
import random
import socket
import os
import sys
import csv

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN_DIR = os.path.join(REPO, "tools", "arm_bin")

# target_key -> (binary, argv, breakpoint symbol)
TARGETS = {
    "ecdsa_det":    {"bin": "ecdsa_sign",   "args": ["det"],    "sym": "mbedtls_ecdsa_sign_det_ext"},
    "ecdsa_hedged": {"bin": "ecdsa_sign",   "args": ["hedged"], "sym": "mbedtls_ecdsa_sign"},
    "ed25519_det":  {"bin": "ed25519_sign", "args": [],         "sym": "crypto_sign_detached"},
    "mldsa_det":    {"bin": "mldsa_sign",   "args": ["det"],    "sym": "PQCLEAN_MLDSA44_CLEAN_crypto_sign_signature"},
    "mldsa_hedged": {"bin": "mldsa_sign",   "args": ["hedged"], "sym": "PQCLEAN_MLDSA44_CLEAN_crypto_sign_signature"},
}

REGS = ["r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7",
        "r8", "r9", "r10", "r11", "r12", "sp", "lr"]

RANDOM_SEED = 1337          # fixed for reproducibility; see fault_model.md
MAX_STEPI = 40              # instructions into the function before the flip
GDB_TIMEOUT_S = 8


def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def run_trial(target_key, stepi, reg, bit):
    t = TARGETS[target_key]
    binpath = os.path.join(BIN_DIR, t["bin"])
    port = free_port()
    outpath = f"/tmp/qinj_{os.getpid()}_{port}.out"

    with open(outpath, "w") as outf:
        qemu = subprocess.Popen(
            ["qemu-arm", "-g", str(port), binpath] + t["args"],
            stdout=outf, stderr=subprocess.STDOUT,
        )
    time.sleep(0.15)

    gdb_cmds = [
        "set pagination off",
        "set confirm off",
        f"target remote :{port}",
        f"break {t['sym']}",
        "continue",
        f"stepi {stepi}",
        f"set ${reg} = ${reg} ^ (1 << {bit})",
        "continue",
    ]
    args = ["gdb-multiarch", "-nx", "-batch"]
    for c in gdb_cmds:
        args += ["-ex", c]

    timed_out = False
    try:
        gdb = subprocess.run(args, capture_output=True, text=True, timeout=GDB_TIMEOUT_S)
        gdb_out = gdb.stdout + gdb.stderr
    except subprocess.TimeoutExpired:
        gdb_out = ""
        timed_out = True

    if qemu.poll() is None:
        qemu.kill()
        qemu.wait()
    time.sleep(0.05)

    try:
        with open(outpath) as f:
            prog_out = f.read()
    except FileNotFoundError:
        prog_out = ""
    if os.path.exists(outpath):
        os.remove(outpath)

    crashed = timed_out or ("Program received signal" in gdb_out)
    sig_released = ("SIG:" in prog_out) or ("SIG_R:" in prog_out)
    verify_ok = "VERIFY:0" in prog_out

    return {
        "crashed": crashed,
        "timed_out": timed_out,
        "sig_released": sig_released,
        "verify_ok": verify_ok,
        "gdb_tail": gdb_out[-400:].replace("\n", " | ").replace(",", ";"),
        "prog_out": prog_out.strip().replace("\n", " | ").replace(",", ";"),
    }


def main():
    n_trials = int(sys.argv[1]) if len(sys.argv) > 1 else 60
    rng = random.Random(RANDOM_SEED)

    out_csv = os.path.join(REPO, "results", "raw", "task_c_campaign.csv")
    os.makedirs(os.path.dirname(out_csv), exist_ok=True)
    fields = ["trial_id", "target", "algorithm", "mode", "stepi", "reg", "bit",
              "crashed", "timed_out", "sig_released", "verify_ok", "gdb_tail", "prog_out"]

    trial_id = 0
    with open(out_csv, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        for target_key in TARGETS:
            algorithm, mode = target_key.rsplit("_", 1)
            for _ in range(n_trials):
                stepi = rng.randint(1, MAX_STEPI)
                reg = rng.choice(REGS)
                bit = rng.randint(0, 31)
                r = run_trial(target_key, stepi, reg, bit)
                row = {"trial_id": trial_id, "target": target_key,
                       "algorithm": algorithm, "mode": mode,
                       "stepi": stepi, "reg": reg, "bit": bit, **r}
                w.writerow(row)
                f.flush()
                trial_id += 1
                print(f"[{trial_id}] {target_key} stepi={stepi} reg={reg} bit={bit} "
                      f"crashed={r['crashed']} released={r['sig_released']} valid={r['verify_ok']}")
    print(f"DONE -> {out_csv} ({trial_id} trials, seed={RANDOM_SEED})")


if __name__ == "__main__":
    main()

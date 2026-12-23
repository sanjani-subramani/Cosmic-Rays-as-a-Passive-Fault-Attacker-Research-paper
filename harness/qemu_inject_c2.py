#!/usr/bin/env python3
"""QEMU-ARM + GDB single-bit-flip fault injector, Task C2's widened model.

Same real ARM Linux (armhf) binaries and real QEMU/gdb mechanism as
harness/qemu_inject.py (Task C), but widened per the Task C2 instructions:
  - the fault's instruction offset is sampled across a much larger window
    (MAX_STEPI below), so faults can land anywhere across the WHOLE
    signing call tree (nonce/masking-vector generation, hashing, scalar
    arithmetic, challenge/response), not just the first 40 instructions;
  - the fault can corrupt either a general-purpose register (as in Task C)
    OR one word of the current stack frame (modeling an SEU hitting the
    key/nonce/intermediate value while it sits in SRAM rather than in a
    CPU register).

Must run under WSL/Linux (qemu-arm, gdb-multiarch are Linux-only):
    wsl -d Ubuntu -- python3 harness/qemu_inject_c2.py [n_trials_per_target]

Output: results/raw/task_c2_qemu_campaign.csv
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

TARGETS = {
    "ecdsa_det":    {"bin": "ecdsa_sign",   "args": ["det"],    "sym": "mbedtls_ecdsa_sign_det_ext"},
    "ecdsa_hedged": {"bin": "ecdsa_sign",   "args": ["hedged"], "sym": "mbedtls_ecdsa_sign"},
    "ed25519_det":  {"bin": "ed25519_sign", "args": [],         "sym": "crypto_sign_detached"},
    "mldsa_det":    {"bin": "mldsa_sign",   "args": ["det"],    "sym": "PQCLEAN_MLDSA44_CLEAN_crypto_sign_signature"},
    "mldsa_hedged": {"bin": "mldsa_sign",   "args": ["hedged"], "sym": "PQCLEAN_MLDSA44_CLEAN_crypto_sign_signature"},
}

REGS = ["r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7",
        "r8", "r9", "r10", "r11", "r12", "sp", "lr"]

RANDOM_SEED = 2025
MAX_STEPI = 4000          # widened: spans the whole real call tree, not just 40 instructions
STACK_WINDOW_WORDS = 16   # memory faults land within [sp, sp+16*4) bytes at the moment they fire
GDB_TIMEOUT_S = 10


def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def run_trial(target_key, stepi, fault_kind, reg_or_word, bit):
    t = TARGETS[target_key]
    binpath = os.path.join(BIN_DIR, t["bin"])
    port = free_port()
    outpath = f"/tmp/qinjc2_{os.getpid()}_{port}.out"

    with open(outpath, "w") as outf:
        qemu = subprocess.Popen(
            ["qemu-arm", "-g", str(port), binpath] + t["args"],
            stdout=outf, stderr=subprocess.STDOUT,
        )
    time.sleep(0.15)

    if fault_kind == "register":
        flip_cmd = f"set ${reg_or_word} = ${reg_or_word} ^ (1 << {bit})"
    else:
        flip_cmd = f"set *(unsigned int*)($sp + {4 * reg_or_word}) = *(unsigned int*)($sp + {4 * reg_or_word}) ^ (1 << {bit})"

    gdb_cmds = [
        "set pagination off",
        "set confirm off",
        f"target remote :{port}",
        f"break {t['sym']}",
        "continue",
        f"stepi {stepi}",
        flip_cmd,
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
    no_fault_applied = "is not running" in gdb_out or "No symbol" in gdb_out
    sig_released = ("SIG:" in prog_out) or ("SIG_R:" in prog_out)
    verify_ok = "VERIFY:0" in prog_out

    return {
        "crashed": crashed,
        "timed_out": timed_out,
        "no_fault_applied": no_fault_applied,
        "sig_released": sig_released,
        "verify_ok": verify_ok,
        "gdb_tail": gdb_out[-400:].replace("\n", " | ").replace(",", ";"),
        "prog_out": prog_out.strip().replace("\n", " | ").replace(",", ";"),
    }


def main():
    n_trials = int(sys.argv[1]) if len(sys.argv) > 1 else 150
    rng = random.Random(RANDOM_SEED)

    out_csv = os.path.join(REPO, "results", "raw", "task_c2_qemu_campaign.csv")
    os.makedirs(os.path.dirname(out_csv), exist_ok=True)
    fields = ["trial_id", "target", "algorithm", "mode", "stepi", "fault_kind",
              "reg_or_word", "bit", "crashed", "timed_out", "no_fault_applied",
              "sig_released", "verify_ok", "gdb_tail", "prog_out"]

    trial_id = 0
    with open(out_csv, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        for target_key in TARGETS:
            algorithm, mode = target_key.rsplit("_", 1)
            for _ in range(n_trials):
                stepi = rng.randint(1, MAX_STEPI)
                fault_kind = rng.choice(["register", "memory"])
                if fault_kind == "register":
                    reg_or_word = rng.choice(REGS)
                else:
                    reg_or_word = rng.randrange(STACK_WINDOW_WORDS)
                bit = rng.randint(0, 31)
                r = run_trial(target_key, stepi, fault_kind, reg_or_word, bit)
                row = {"trial_id": trial_id, "target": target_key,
                       "algorithm": algorithm, "mode": mode,
                       "stepi": stepi, "fault_kind": fault_kind,
                       "reg_or_word": reg_or_word, "bit": bit, **r}
                w.writerow(row)
                f.flush()
                trial_id += 1
                print(f"[{trial_id}] {target_key} stepi={stepi} {fault_kind}={reg_or_word} bit={bit} "
                      f"crashed={r['crashed']} released={r['sig_released']} valid={r['verify_ok']}")
    print(f"DONE -> {out_csv} ({trial_id} trials, seed={RANDOM_SEED}, MAX_STEPI={MAX_STEPI})")


if __name__ == "__main__":
    main()

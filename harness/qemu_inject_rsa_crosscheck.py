#!/usr/bin/env python3
"""
Phase 2 Task E: cross-check harness. Runs the SAME RSA-CRT algorithm
(targets/arm_linux/rsa_crt_sign.c, byte-for-byte copied from
targets/rsa_crt_sign.c -- see that file's header) under QEMU-ARM + gdb,
using the same widened whole-function fault model as
harness/qemu_inject_c2.py (random instruction offset across the whole
call tree from main() -- covering both CRT branches and the combination
step -- register OR stack-memory fault), and a different random message
per trial, exactly matching harness/campaign_c2a_rsa.py's Unicorn
methodology on the Python side (attacks/bellcore.py's Bellcore attack).

This is this laptop-only project's substitute for cross-checking against
real hardware: two independently-built ARM emulators (Unicorn, running
the signing code as bare Cortex-M Thumb machine code with no OS; QEMU-ARM,
running the SAME algorithm as a normal Linux user-mode ARM process) should
agree, within statistical noise, on the Bellcore-exploitable rate once a
signature is released invalid -- if they do, that is evidence the
measured rate reflects the fault model and the algorithm, not an artifact
of either specific emulator's internals. It is NOT a substitute for
testing on physical silicon, which this project has no access to; that
limitation is stated plainly in results/crosscheck.md.

Must run under WSL/Linux. Usage:
    wsl -d Ubuntu -- python3 harness/qemu_inject_rsa_crosscheck.py [n_trials]
Output: results/raw/task_e_rsa_qemu_crosscheck.csv
"""
import csv
import math
import os
import random
import socket
import subprocess
import sys
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "attacks"))
sys.path.insert(0, os.path.join(REPO, "targets"))
import bellcore  # noqa: E402
import key_setup  # noqa: E402

BINPATH = os.path.join(REPO, "tools", "arm_bin", "rsa_crt_sign")
REGS = ["r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7",
        "r8", "r9", "r10", "r11", "r12", "sp", "lr"]
STACK_WINDOW_WORDS = 16
MAX_STEPI = 2000
GDB_TIMEOUT_S = 10
RANDOM_SEED = 2026


def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def run_trial(m, stepi, fault_kind, reg_or_word, bit):
    port = free_port()
    outpath = f"/tmp/qinj_rsa_{os.getpid()}_{port}.out"

    with open(outpath, "w") as outf:
        qemu = subprocess.Popen(
            ["qemu-arm", "-g", str(port), BINPATH, str(m)],
            stdout=outf, stderr=subprocess.STDOUT,
        )
    time.sleep(0.15)

    if fault_kind == "register":
        flip_cmd = f"set ${reg_or_word} = ${reg_or_word} ^ (1 << {bit})"
    else:
        flip_cmd = (f"set *(unsigned int*)($sp + {4 * reg_or_word}) = "
                    f"*(unsigned int*)($sp + {4 * reg_or_word}) ^ (1 << {bit})")

    gdb_cmds = [
        "set pagination off", "set confirm off",
        f"target remote :{port}",
        "break main", "continue",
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
    sig_released = "SIG:" in prog_out
    verify_ok = "VERIFY:0" in prog_out

    sig = None
    if sig_released:
        for line in prog_out.splitlines():
            if line.startswith("SIG:"):
                sig = int(line[4:])
                break

    return {
        "crashed": crashed, "sig_released": sig_released, "verify_ok": verify_ok,
        "sig": sig, "prog_out": prog_out.strip().replace("\n", " | "),
    }


def wilson_ci(successes, n, z=1.96):
    if n == 0:
        return (float("nan"), float("nan"))
    p = successes / n
    denom = 1 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    half = (z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))) / denom
    return (max(0.0, center - half), min(1.0, center + half))


def main():
    n_trials = int(sys.argv[1]) if len(sys.argv) > 1 else 300
    rng = random.Random(RANDOM_SEED)
    key = key_setup.DEMO_KEY

    out_csv = os.path.join(REPO, "results", "raw", "task_e_rsa_qemu_crosscheck.csv")
    os.makedirs(os.path.dirname(out_csv), exist_ok=True)
    fields = ["trial_id", "m", "stepi", "fault_kind", "reg_or_word", "bit",
              "crashed", "sig_released", "verify_ok", "sig", "attack_result", "prog_out"]

    n_released_invalid = 0
    n_exploitable = 0
    with open(out_csv, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        for trial_id in range(n_trials):
            m = rng.randrange(1, key.n)
            stepi = rng.randint(1, MAX_STEPI)
            fault_kind = rng.choice(["register", "memory"])
            if fault_kind == "register":
                reg_or_word = rng.choice(REGS)
            else:
                reg_or_word = rng.randrange(STACK_WINDOW_WORDS)
            bit = rng.randint(0, 31)

            r = run_trial(m, stepi, fault_kind, reg_or_word, bit)
            attack_result = "not_faulty"
            if r["sig_released"] and not r["verify_ok"]:
                n_released_invalid += 1
                rec = bellcore.recover_key(r["sig"], m, key.e, key.n)
                if rec is not None and rec["p"] * rec["q"] == key.n and {rec["p"], rec["q"]} == {key.p, key.q}:
                    attack_result = "full"
                    n_exploitable += 1
                else:
                    attack_result = "none"

            row = {"trial_id": trial_id, "m": m, "stepi": stepi, "fault_kind": fault_kind,
                   "reg_or_word": reg_or_word, "bit": bit, "attack_result": attack_result, **r}
            w.writerow(row)
            f.flush()
            if trial_id % 50 == 0:
                print(f"[{trial_id}/{n_trials}] crashed={r['crashed']} released={r['sig_released']} "
                      f"valid={r['verify_ok']} attack={attack_result}")

    p_wrong = n_released_invalid / n_trials
    p_exploit = (n_exploitable / n_released_invalid) if n_released_invalid else float("nan")
    ci = wilson_ci(n_exploitable, n_released_invalid) if n_released_invalid else (float("nan"), float("nan"))
    print(f"\n{n_trials} trials, seed={RANDOM_SEED}")
    print(f"released invalid: {n_released_invalid}/{n_trials} ({p_wrong:.3f})")
    print(f"exploitable | invalid: {n_exploitable}/{n_released_invalid} ({p_exploit:.3f}), "
          f"95% CI [{ci[0]:.3f}, {ci[1]:.3f}]")
    print(f"-> {out_csv}")


if __name__ == "__main__":
    main()

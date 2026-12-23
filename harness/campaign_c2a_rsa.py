#!/usr/bin/env python3
"""
Phase 2 Task C2a: a large, realistic single-fault campaign against the
Phase 1 RSA-CRT Cortex-M/Unicorn signer, using harness/rsa_whole_function_inject.py's
whole-function fault model (one bit flip, at a random instruction anywhere
across BOTH CRT branches and the combination step, into either a random
general-purpose register or a random word of the current stack frame).

Each trial signs a DIFFERENT random message m (not the fixed demo message).
Every resulting signature is treated as released (no verify-before-release
countermeasure modeled here -- see docs/notes/phase2_taskC2_summary.md for
why: this models the real, vulnerable population Ryan et al., "Passive SSH
Key Compromise via Lattices", CCS 2023, found in the wild, where faulty
RSA-CRT signatures from real devices were sent out unchecked).

For every released signature, runs attacks/bellcore.py's Bellcore gcd
attack and records whether it recovered the full private key.
"""
import csv
import math
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "harness"))
sys.path.insert(0, str(ROOT / "targets"))
sys.path.insert(0, str(ROOT / "attacks"))
import rsa_whole_function_inject as RWF  # noqa: E402
import key_setup  # noqa: E402
import bellcore  # noqa: E402

N_TRIALS = 2000
SEED = 2024
OUT_CSV = ROOT / "results" / "raw" / "task_c2a_rsa_campaign.csv"

REG_NAMES = list(RWF.GP_REGS.keys())
N_STACK_WORDS = RWF.STACK_WINDOW_BYTES // 4


def main():
    key = key_setup.DEMO_KEY
    rng = random.Random(SEED)
    rows = []
    n_exploitable = 0
    n_released_faulty = 0
    n_crashed = 0

    for trial_id in range(N_TRIALS):
        m = rng.randrange(1, key.n)
        fault_kind = rng.choice(["register", "memory"])
        if fault_kind == "register":
            reg_or_word = rng.choice(REG_NAMES)
            bit = rng.randrange(32)
        else:
            reg_or_word = rng.randrange(N_STACK_WORDS)
            bit = rng.randrange(32)

        total = RWF.count_total_instructions(m, key.p, key.q, key.dp, key.dq, key.qinv)
        target_instr = rng.randrange(1, total + 1)

        result = RWF.sign_with_whole_function_fault(
            m, key.p, key.q, key.dp, key.dq, key.qinv,
            target_instr, fault_kind, reg_or_word, bit)

        s1_true = pow(m % key.p, key.dp, key.p)
        s2_true = pow(m % key.q, key.dq, key.q)

        if result["crashed"]:
            n_crashed += 1
            rows.append({
                "trial_id": trial_id, "m": m, "fault_kind": fault_kind,
                "reg_or_word": reg_or_word, "bit": bit,
                "target_instr": target_instr, "total_instr": total,
                "landed_in": result["landed_in"], "injected": result["injected"],
                "s1_true": s1_true, "s2_true": s2_true,
                "s1_used": "", "s2_used": "",
                "sig": "", "verify_ok": "", "attack_result": "crashed",
                "recovered_p": "", "recovered_q": "",
            })
            continue

        sig = result["sig"]
        verify_ok = pow(sig, key.e, key.n) == (m % key.n)

        attack_result = "not_faulty"
        recovered = {}
        if not verify_ok:
            n_released_faulty += 1
            rec = bellcore.recover_key(sig, m, key.e, key.n)
            if rec is not None and rec["p"] * rec["q"] == key.n and {rec["p"], rec["q"]} == {key.p, key.q}:
                attack_result = "full"
                n_exploitable += 1
            else:
                attack_result = "none"
            recovered = rec or {}

        rows.append({
            "trial_id": trial_id, "m": m, "fault_kind": fault_kind,
            "reg_or_word": reg_or_word, "bit": bit,
            "target_instr": target_instr, "total_instr": total,
            "landed_in": result["landed_in"], "injected": result["injected"],
            "s1_true": s1_true, "s2_true": s2_true,
            "s1_used": result["s1_used"], "s2_used": result["s2_used"],
            "sig": sig, "verify_ok": verify_ok, "attack_result": attack_result,
            "recovered_p": recovered.get("p", ""), "recovered_q": recovered.get("q", ""),
        })

        if trial_id % 200 == 0:
            print(f"  trial {trial_id}/{N_TRIALS}...")

    OUT_CSV.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = list(rows[0].keys())
    with open(OUT_CSV, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(rows)

    p_wrong = n_released_faulty / N_TRIALS
    p_exploit_given_wrong = (n_exploitable / n_released_faulty) if n_released_faulty else float("nan")
    # Wilson score 95% CI for p_exploit_given_wrong
    ci = wilson_ci(n_exploitable, n_released_faulty) if n_released_faulty else (float("nan"), float("nan"))

    print(f"\n{N_TRIALS} trials, seed={SEED}")
    print(f"crashed (no signature produced): {n_crashed}/{N_TRIALS} ({n_crashed / N_TRIALS:.3f})")
    print(f"released invalid (wrong) signatures: {n_released_faulty}/{N_TRIALS} ({p_wrong:.3f})")
    print(f"of those, Bellcore attack fully recovered the key: {n_exploitable}/{n_released_faulty} "
          f"({p_exploit_given_wrong:.3f}), 95% CI [{ci[0]:.3f}, {ci[1]:.3f}]")
    print(f"-> {OUT_CSV}")


def wilson_ci(successes, n, z=1.96):
    if n == 0:
        return (float("nan"), float("nan"))
    p = successes / n
    denom = 1 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    half = (z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))) / denom
    return (max(0.0, center - half), min(1.0, center + half))


if __name__ == "__main__":
    main()

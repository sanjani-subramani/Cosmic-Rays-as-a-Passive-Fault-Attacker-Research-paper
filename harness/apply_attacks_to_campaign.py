#!/usr/bin/env python3
"""
Phase 2 Task D3: run the Task D1 attacks against the real Task C campaign
output (results/raw/task_c_campaign.csv, 500 trials), and record, per
trial that released an invalid signature, whether the matching attack
recovers the key (full / partial / none / not_applicable).

Honesty note, central to this script's results (see
docs/notes/phase2_taskD_summary.md for the full discussion): Task C's
campaign binaries each sign a SINGLE FIXED message every trial. Several of
the Task D1 attacks need a precondition that a fixed-single-message
campaign structurally cannot produce:
  - Ed25519 (Romailler-Pelissier) needs the faulty signature's R to match
    the unfaulted baseline's R for the SAME message (checkable here).
  - ECDSA "same-r" direct recovery (Method A) needs the same thing, and
    additionally only applies to the DETERMINISTIC ECDSA target, because
    ECDSA-hedged has no stable baseline r to compare against (every
    unfaulted hedged run already uses a different random r).
  - ECDSA's lattice method (Method B) needs MANY signatures with a
    DELIBERATELY biased nonce across many different messages/keys -- not
    one fixed message's worth of random-register-fault trials.
  - ML-DSA (Groot Bruinderink & Pessl) needs two signatures sharing the
    same masking vector y with DIFFERENT challenges c -- again requires
    different messages, which this campaign never produced, AND requires
    decoding the real z component out of PQClean's packed FIPS 204
    signature encoding, which this pass does not implement.
These are reported as "not_applicable" with a reason, not silently
skipped or guessed around.
"""
import csv
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "attacks"))
import ed25519_fault as EDF  # noqa: E402
import ecdsa_fault as EF  # noqa: E402
import p256  # noqa: E402

CAMPAIGN_CSV = ROOT / "results" / "raw" / "task_c_campaign.csv"
OUT_CSV = ROOT / "results" / "raw" / "task_d_attack_log.csv"

# --- known baselines (same fixed key/message used by every trial; see
# targets/arm_linux/*.c and docs/notes/harness_design.md) ---
ED25519_PK = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
ED25519_MESSAGE = b""
ED25519_BASELINE_SIG = ("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555"
                         "fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
ED25519_BASELINE_R = bytes.fromhex(ED25519_BASELINE_SIG[:64])
ED25519_BASELINE_S = int.from_bytes(bytes.fromhex(ED25519_BASELINE_SIG[64:]), "little")

ECDSA_N = p256.N
ECDSA_D_TRUE = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721 % ECDSA_N
ECDSA_Q = p256.scalar_mult(ECDSA_D_TRUE, p256.G)
ECDSA_H_TRUE = 0xAF2BDBE1AA9B6EC1E2ADE1D694F41FC71A831D0268E9891562113D8A62ADD1BF
ECDSA_BASELINE_R = 0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716
ECDSA_BASELINE_S = 0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8


def parse_prog_out(prog_out):
    """Recover the printed SIG/SIG_R/SIG_S fields from a campaign row's
    captured stdout (fields were joined with ' | ' when the campaign CSV
    was written)."""
    fields = {}
    for part in prog_out.split(" | "):
        if ":" in part:
            k, _, v = part.partition(":")
            fields[k.strip()] = v.strip()
    return fields


def attack_ed25519(fields):
    sig_hex = fields.get("SIG")
    if not sig_hex or len(sig_hex) != 128:
        return ("not_applicable", "no/short signature captured")
    r_faulty = bytes.fromhex(sig_hex[:64])
    s_faulty = int.from_bytes(bytes.fromhex(sig_hex[64:]), "little")
    if r_faulty != ED25519_BASELINE_R:
        return ("not_applicable", "fault changed R (nonce perturbed); "
                                   "Romailler-Pelissier precondition (same R) not met")
    result = EDF.recover_scalar_from_fault(
        r_faulty, ED25519_BASELINE_S, s_faulty, ED25519_PK, ED25519_MESSAGE)
    if result is None:
        return ("none", "same R, but no single-byte challenge corruption matched")
    a_rec, pos, tb, fb = result
    return ("full", f"recovered secret scalar a; byte pos={pos} {tb:#x}->{fb:#x}")


def attack_ecdsa_det(fields):
    r_hex = fields.get("SIG_R")
    s_hex = fields.get("SIG_S")
    if not r_hex or not s_hex:
        return ("not_applicable", "no signature captured")
    r_faulty = int(r_hex, 16)
    s_faulty = int(s_hex, 16)
    if r_faulty != ECDSA_BASELINE_R:
        return ("not_applicable", "fault changed r (nonce perturbed); "
                                   "same-r precondition not met")
    result = EF.recover_d_same_r_bruteforce_bitflip(
        ECDSA_BASELINE_R, ECDSA_H_TRUE, ECDSA_BASELINE_S, s_faulty, ECDSA_Q, ECDSA_N)
    if result is None:
        return ("none", "same r, but no single-bit hash-flip hypothesis matched")
    d_rec, bit = result
    return ("full", f"recovered full private key d; hash bit {bit}")


def attack_ecdsa_hedged(fields):
    return ("not_applicable", "ECDSA-hedged has no fixed baseline r to compare against "
                               "(every unfaulted run is already randomized); Method A needs "
                               "one, and Method B (lattice) needs many different-message, "
                               "known-nonce-bias signatures this single-message campaign "
                               "cannot provide")


def attack_mldsa(fields):
    return ("not_applicable", "requires two signatures of DIFFERENT messages sharing the "
                               "same masking vector y, which this single-fixed-message "
                               "campaign cannot produce, and requires decoding z out of the "
                               "packed FIPS 204 signature, not implemented in this pass")


ATTACKS = {
    "ed25519_det": attack_ed25519,
    "ecdsa_det": attack_ecdsa_det,
    "ecdsa_hedged": attack_ecdsa_hedged,
    "mldsa_det": attack_mldsa,
    "mldsa_hedged": attack_mldsa,
}


def main():
    rows_out = []
    with open(CAMPAIGN_CSV, newline="") as f:
        csv.field_size_limit(10 ** 9)
        for row in csv.DictReader(f):
            target = row["target"]
            crashed = row["crashed"] == "True"
            released = row["sig_released"] == "True"
            valid = row["verify_ok"] == "True"
            if crashed or not released or valid:
                continue  # D3 only concerns trials that RELEASED AN INVALID signature
            fields = parse_prog_out(row["prog_out"])
            outcome, detail = ATTACKS[target](fields)
            rows_out.append({
                "trial_id": row["trial_id"],
                "target": target,
                "algorithm": row["algorithm"],
                "mode": row["mode"],
                "stepi": row["stepi"],
                "reg": row["reg"],
                "bit": row["bit"],
                "key_recovered": outcome,
                "detail": detail,
            })

    OUT_CSV.parent.mkdir(parents=True, exist_ok=True)
    fields_out = ["trial_id", "target", "algorithm", "mode", "stepi", "reg", "bit",
                  "key_recovered", "detail"]
    with open(OUT_CSV, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields_out)
        w.writeheader()
        w.writerows(rows_out)

    print(f"{len(rows_out)} invalid-signature trials analyzed -> {OUT_CSV}")
    by_target = {}
    for r in rows_out:
        by_target.setdefault(r["target"], {}).setdefault(r["key_recovered"], 0)
        by_target[r["target"]][r["key_recovered"]] += 1
    for t, counts in by_target.items():
        print(f"  {t}: {counts}")


if __name__ == "__main__":
    main()

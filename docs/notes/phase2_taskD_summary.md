# Phase 2 Task D summary — key-recovery attacks

## What was done

- **D1 (attacks/).** Implemented four fault/key-recovery attacks, each
  citing the exact paper it follows:
  - `attacks/bellcore.py` (reused from Phase 1, unchanged) — RSA-CRT,
    Boneh, DeMillo, Lipton, "On the Importance of Eliminating Errors in
    Cryptographic Computations", J. Cryptology 14(2), 2001, pp. 101-119.
  - `attacks/ecdsa_fault.py` — ECDSA P-256. Two methods: a direct
    same-nonce/corrupted-hash recovery (no lattice needed), and a
    Hidden-Number-Problem lattice (Boneh-Venkatesan embedding, LLL via
    `fpylll`) implementing Naccache, Nguyen, Tunstall, Whelan,
    "Experimenting with Faults, Lattices and the DSA", PKC 2005, LNCS
    3386, pp. 16-28. Uses `attacks/p256.py`, from-scratch NIST P-256
    arithmetic, self-verified against the RFC 6979 Appendix A.2.5 vector.
  - `attacks/ed25519_fault.py` — Ed25519, Romailler & Pelissier,
    "Practical Fault Attack against the Ed25519 and EdDSA Signature
    Schemes", FDTC 2017, pp. 17-24 (DOI 10.1109/FDTC.2017.12): brute-force
    recovery of the corrupted single byte of the internal challenge hash,
    recovering the secret scalar `a` (half the expanded secret key, as
    the paper states).
  - `attacks/mldsa_fault.py` — ML-DSA-44, Groot Bruinderink & Pessl,
    "Differential Fault Attacks on Deterministic Lattice Signatures",
    IACR TCHES 2018(3), pp. 21-43 (DOI 10.13154/tches.v2018.i3.21-43):
    full masking-vector-reuse linear-algebra recovery of a secret
    polynomial, with a from-scratch FIPS 204 Algorithm 29 (SampleInBall)
    implementation. What it can recover: one secret-vector polynomial per
    reused-nonce pair (shown for `s1[0]`; the rest is mechanically
    identical). What it cannot recover, as implemented: the paper's
    *partial* nonce-reuse/lattice variant was not implemented, and
    nothing here extracts `s1`, `y`, or `z` out of a live PQClean
    signing/signature encoding — the positive control uses synthetic
    (but correctly-ranged) secret/masking values and this project's own
    from-scratch SampleInBall for the challenges.

- **D2 (results/positive_controls/).** Built a TARGETED fault for every
  algorithm, matching its cited paper's exact precondition, and confirmed
  full recovery:

  | Algorithm | Targeted fault | Result |
  |---|---|---|
  | RSA-CRT | bit 3 of the s1 CRT branch (Phase 1 Unicorn run) | PASS — exact p, q, d recovered |
  | ECDSA P-256 (Method A) | hash bit 17 flipped after nonce finalized | PASS — exact d and fault location recovered |
  | ECDSA P-256 (Method B) | top 48 nonce bits zeroed, 30 signatures | PASS — exact d recovered via LLL |
  | Ed25519 | challenge byte 7 corrupted (0x3d -> 0xaa) after R finalized | PASS — exact secret scalar and fault location recovered |
  | ML-DSA-44 | masking vector y fully reused across 2 different-challenge signatures | PASS — exact secret polynomial (256/256 coefficients) recovered |

  No attack failed its positive control. One real engineering problem was
  found and fixed along the way, not hidden: the first ECDSA lattice
  construction attempt worked only for "lucky" (numerically small)
  private keys, because the private-key coordinate wasn't scaled to the
  same order of magnitude as the bounded nonce coordinates; fixed by
  scaling the bounded coordinates up by `n // B` (see the comments in
  `attacks/ecdsa_fault.py`). Verified against the real RFC 6979 test
  private key only after this fix.

- **D3 (results/raw/task_d_attack_log.csv, via
  harness/apply_attacks_to_campaign.py).** Took the 21 real invalid
  signatures released in Task C's 500-trial campaign
  (`results/raw/task_c_campaign.csv`) and checked each against the
  matching attack's actual precondition. **Result: 0/21 were
  exploitable** — every one failed the precondition check (e.g., "fault
  changed r/R, nonce also perturbed" or "no stable baseline to compare
  against in hedged mode"), not the attack's mathematics itself (which is
  separately proven correct by D2). This is reported honestly as a real,
  if negative, finding — see `results/task_d_findings.md` for why.

- **D4 (results/).** `results/task_d_summary.csv` (random-campaign vs.
  targeted-fault result, per algorithm/mode) and
  `results/task_d_findings.md` (plain-language explanation).

## NOT FOUND / explicitly not done

- No real published measured SEU-rate-weighted "probability of key
  leakage per year" was computed in Task D — that is Task F (risk model),
  not yet reached.
- The ML-DSA attack's *partial* nonce-reuse / lattice-reduction variant
  (as opposed to the *full* reuse variant implemented here) was not
  implemented; Groot Bruinderink & Pessl's paper covers both.
- No code was written to decode `s1`, `y`, or `z` out of a real PQClean
  ML-DSA-44 keypair/signature's packed byte encoding; the ML-DSA positive
  control uses synthetic (correctly-ranged) values instead, stated
  explicitly in `results/positive_controls/mldsa_proof.py`'s docstring.
- fpylll (not SageMath) was used for the ECDSA lattice step: SageMath is
  not packaged for Ubuntu 24.04 via apt (would need an hours-long
  from-source build); the user chose fpylll (the same underlying LLL/BKZ
  library SageMath itself wraps) when asked, installed via
  `sudo apt install -y python3-fpylll` in WSL.
- A third-party reference implementation (bitlogik/lattice-attack, GPL-3.0)
  was consulted for the general *shape* of the HNP lattice construction
  (an (m+2)-dimensional embedding with separate coefficient/offset rows)
  during debugging, but no code from it was copied; `attacks/ecdsa_fault.py`
  is an independent, from-scratch implementation, debugged and verified
  against this project's own real test vectors.

## No manual action needed beyond what was already asked

The only manual step in Task D was the `sudo apt install -y
python3-fpylll` command, already requested and completed by the user
before this write-up.

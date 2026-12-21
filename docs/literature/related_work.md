# Related Work (Phase 1, verified)

Verification date: 2026-12-22. "Verified" means I opened the page (publisher, proceedings, arXiv, ePrint, CISPA, USENIX or Crossref) and confirmed title, authors, year, venue. Anything I could only see in a search snippet is marked **snippet only**. Paywalled items are marked **abstract only**.

## Search log (queries run)
Run with a general web search engine (IEEE Xplore, ACM DL and Google Scholar were NOT searched directly; they are not scriptable from this laptop without logins, so coverage of those databases is indirect. Repeat manually, see summary.)

| # | Query | Result |
|---|-------|--------|
| 1 | single event upset signature key recovery (+ naturally occurring fault, cosmic ray bit flip cryptographic key) | Gutmann slides, CWE-1261; no measured satellite study |
| 2 | radiation fault attack cryptography satellite | RADSIM, Logical Maneuvers (SpaceSec 2025), Thummala et al.; no key-leak quantification |
| 3 | naturally occurring faults digital signatures private key leakage RSA-CRT | USENIX Sec 2022 "Open to a fault"; CCS 2023 SSH paper |
| 4 | SEU fault injection satellite firmware | CubeSatFI thesis, BITFLIPS (NASA NTRS), FPGA SEU emulators (all snippet only) |
| 5 | fault attack ML-DSA Dilithium | eprint 2026/1344, 2025/2029, 2024/238, 2024/138, 2026/2566 |
| 6 | EdDSA fault attack | Romailler-Pelissier FDTC 2017, Samwel et al. CT-RSA 2018, Cao et al. eprint 2020/803 |
| 7 | Bellcore RSA CRT fault attack | Boneh-DeMillo-Lipton, J. Cryptology 2001 |
| 8 | FIPS 204 | NIST FIPS 204 (Aug 2024) |
| 9 | Feretzakis/Papaspyridis, Thummala/Rice/Falco, Willbold SPACE RADSIM (by title) | all found and opened |

NDSS SpaceSec proceedings were reached only through the Thummala paper and the "Logical Maneuvers" hit; the full SpaceSec 2023-2026 programmes were NOT enumerated.

## Papers

Format: what it did / platform / fault model / how OUR work differs.

### 1. Boneh, DeMillo, Lipton. "On the Importance of Eliminating Errors in Cryptographic Computations." J. Cryptology 14(2):101-119, 2001 (DOI 10.1007/s001450010016). Verified (Crossref, search of publisher records; Eurocrypt'97 predecessor).
- Did: showed a single faulty RSA-CRT signature exposes the private key (gcd of s^e - m with N); also Fiat-Shamir/Schnorr. Theory, no platform. Fault model: one random hardware fault in one CRT half.
- Ours: we put this in an orbit-radiation context and quantify the probability that such a fault occurs, not just that it is exploitable.

### 2. Sullivan, Sippe, Heninger, Wustrow. "Open to a fault: On the passive compromise of TLS keys via transient errors." USENIX Security 2022. Verified (usenix.org page: authors, title, venue, year).
- Did: measured naturally occurring faulty RSA signatures in historical and active TLS scans; recovered private keys from a small number of hosts. Platform: Internet servers. Fault model: natural/unknown transient faults, passive observer.
- Ours: same passive-observer threat model, but the fault source is a modelled, orbit-specific radiation environment on satellite hardware; we predict rates rather than scan for incidents.
- Note: not in your required list but it is the closest precedent. Details beyond the page metadata are from search-result excerpts (snippet only).

### 3. Ryan, He, Sullivan, Heninger. "Passive SSH Key Compromise via Lattices." ACM CCS 2023 (DOI 10.1145/3576915.3616629). Verified (Crossref + MIT DSpace record).
- Did: lattice method recovering RSA host keys from SSH signatures containing naturally occurring faults, using only passive observation; 4,962 invalid signatures, 189 unique keys (figures from search excerpts of paper/poster; check against paper text before citing).
- Ours: extends the "passive observer + natural fault" idea to satellites and to multiple schemes; we add radiation-rate quantification and countermeasure cost.

### 4. Willbold, Cloosters, Wörner, Buchmann, Schloegel, Davi, Holz. "Space RADSIM: Binary-Agnostic Fault Injection to Evaluate Cosmic Radiation Impact on Exploit Mitigation Techniques in Space." IEEE S&P 2025 (DOI 10.1109/SP61157.2025.00139). Verified (CISPA page + Crossref). First author is Willbold.
- Did: binary-level fault injection (bit flips) over 381 small-satellite designs, >21 billion faults, to see how exploit mitigations (CFI, stack protection, etc.) change error probability (up to +19% per CISPA abstract).
- Ours: RADSIM asks "do exploit mitigations make firmware less robust to bit flips?". It does not study signing-key leakage. Possible tool/idea reuse (binary-level injection).

### 5. Feretzakis, Papaspyridis. "Fault Limits of Key-Bound Masked Publication for ML-DSA-44: Cross-ISA Counterexamples, Key Recovery, and a Hardened Release Decision." arXiv:2612.08803, 5 Dec 2026, preprint. Verified (arXiv page + full PDF text read locally).
- Did: ML-DSA-44 signing on emulated RV32IMC and Cortex-M3; compares direct publication, private staging, key-bound masking; secret vector s1 recovered in all 800 trials for direct/private staging under predictable-seed faults, 0/400 for key-bound masking; release decision overhead 0.04-0.07 pp. Fault model: single upset at a uniformly drawn step in emulation.
- Radiation content (read in PDF): the paper states "No radiation exposure or physical memory layout was measured" and that its counts "are not mission rates, which would require the orbit's radiation environment, the device's upset response and the exposure time" (its Sections 2 and 5 text). It cites Bentoutou & Djaifri for satellite RAM upsets.
- Ours: this is the closest technical neighbour and it **explicitly leaves the mission-rate question open**, which is our RQ2. We must cite and differentiate: ML-DSA only, emulation, no orbit rates, no RSA/ECDSA/EdDSA comparison.

### 6. Thummala, Rice, Falco. "Why is Space Cybersecurity Unique?" NDSS SpaceSec 2026 (ndss-symposium.org PDF spacesec26-55). Verified (PDF text read locally). Author is "Rice" (JPL), not "Race".
- Did: position paper; mission-centric security argument. Includes a table of radiation-induced SEU effects on cryptographic state (AES key bit flip, key-index flip, auth-policy flag, nonce counter).
- Does not discuss signature generation faults or signing-key leakage; no rates, no experiment.
- Ours: quantitative, signing-specific, key-recovery focused.

### 7. Gutmann, "Radiation-induced Cryptographic Failures and How to Defend Against Them." Slides, University of Auckland (cs.auckland.ac.nz/~pgut001/pubs/faults.pdf). Verified as accessible; no date or venue printed in the text I extracted: **venue/date NOT FOUND**.
- Did: conceptual overview; states faults in crypto computation can leak keys, ECC particularly susceptible, lists radiation failures. No measurement.
- Ours: quantification. Cite as "presentation slides, undated".

### 8. EdDSA fault attacks
- Romailler, Pelissier. "Practical Fault Attack against the Ed25519 and EdDSA Signature Schemes." FDTC 2017 (DOI 10.1109/FDTC.2017.12). Verified (Crossref). Single fault on deterministic nonce derivation -> key recovery; Arduino/voltage glitch (platform from search excerpt only).
- Samwel, Batina, Bertoni, Daemen, Susella. "Breaking Ed25519 in WolfSSL." CT-RSA 2018 (DOI 10.1007/978-3-319-76953-0_1). Verified (Crossref). Fault attack on WolfSSL Ed25519 on a 32-bit microcontroller.
- Cao, Shi, Chen, Chen, Fan, Wu (author list as shown on page; check completeness). "Lattice-based Fault Attacks on Deterministic Signature Schemes of ECDSA and EdDSA." IACR ePrint 2020/803. Verified title/first authors (ePrint page); venue NOT CONFIRMED (ePrint).
- Ours: we model the fault as radiation-induced, random in space and time, rather than attacker-chosen glitches, and we compute the per-year probability.

### 9. Fault attacks on ML-DSA / Dilithium (all ePrint; only title, authors, year confirmed; content from search excerpts = snippet only)
- Shin, Jeon, Bae, Park, Kim. "Public Coefficient Matters: A Practical Differential Fault Attack on ML-DSA and HAETAE." ePrint 2026/1344. Search excerpt says one faulted signature suffices in deterministic mode; not independently confirmed.
- Krahmer, Pessl, Land, Güneysu. "Correction Fault Attacks on Randomized CRYSTALS-Dilithium." ePrint 2024/138. (An earlier note attributing this to Espitau et al. was WRONG and is discarded.)
- Jendral. "A Single Trace Fault Injection Attack on Hedged CRYSTALS-Dilithium." ePrint 2024/238.
- Bauer, De Santis. "Forging Dilithium and Falcon Signatures by Single Fault Injection." ePrint 2025/2029.
- Meng. "Fault-Induced Nonce Repetition in Threshold Lattice Signatures: ..." ePrint 2026/2566 (title/author only).
- Ours: RQ1 will test which ML-DSA fault locations leak under a single random bit flip, in the standard hedged mode.
- Peer-reviewed venues for these were NOT confirmed.

### 10. NIST FIPS 204, "Module-Lattice-Based Digital Signature Standard," Aug 13, 2024. Verified (csrc.nist.gov / Federal Register). Specifies ML-DSA, derived from CRYSTALS-Dilithium; includes hedged and deterministic signing variants.

### 11. Related, snippet only (not cited until opened)
CubeSatFI (Univ. Coimbra thesis), BITFLIPS (NASA NTRS 20080048158), nanosatellite fault-injection (arXiv 2102.11776), "Logical Maneuvers" (arXiv 2501.13894, SpaceSec 2025, defence against adversarial faults). These are about fault injection or detection, not signing-key leakage.

## Verdict
**Does any paper already measure radiation-induced signing-key leakage for satellites? NO (in what I could search and open).**

Evidence:
1. Feretzakis & Papaspyridis (Dec 2026) is the nearest work, and it states in its own text that no radiation exposure was measured and its counts are not mission rates.
2. Sullivan et al. (2022) and Ryan et al. (2023) measure natural faults leaking RSA keys on Internet servers, not satellites or radiation environments.
3. Willbold et al. (2025) studies radiation bit flips on satellite firmware but for exploit mitigations, not signing.
4. Thummala et al. (2026) and Gutmann's slides discuss the concept, without quantification or signature-fault analysis.

Limits of this verdict: IEEE Xplore, ACM DL, Google Scholar and the full SpaceSec programmes were not searched directly; 6 ePrint papers were only partially read; the full text of Feretzakis' sections 4+ beyond what I extracted was not read in detail. A manual Scholar/Xplore sweep is recommended before submission. Novelty risk is **medium-high** because the Feretzakis paper (Dec 2026) is recent and adjacent.

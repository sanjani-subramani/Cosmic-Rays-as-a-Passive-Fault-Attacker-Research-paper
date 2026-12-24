# Phase 3 summary: paper draft, self-review, build, venues

## What was written

`paper/main.tex` (IEEEtran conference template) + seven section files in
`paper/sections/`, committed one at a time with a 3-line update after
each: abstract/introduction, background and threat model, related work,
methodology, results, limitations, conclusion and future work. References
resolve automatically via `\bibliography{../docs/literature/references}`
(bibtex, IEEEtran.bst style).

## Self-review pass (Task 9)

- **Every `\cite{}` key used in the draft cross-checked against
  `docs/literature/references.bib` in both directions**: zero keys cited
  that are missing from the bib, and (after adding six `\cite{}` calls
  that were missing for data-source entries that existed in the bib but
  were never actually invoked -- Ladbury 2013, Bentoutou 2008, SPENVIS,
  Owens et al., the wolfSSL blog, and the EnduroSat OBC page) zero bib
  entries left uncited.
- **Every `\ref{}` cross-checked against its `\label{}`**: all resolve;
  pdflatex's final pass produced zero "undefined reference" warnings.
- **Every `\includegraphics` path checked to exist on disk**: all four
  figures found.
- **Every number in the Results section manually re-derived from its
  source CSV** before being typed into the LaTeX (not copy-pasted from an
  earlier summary): RSA-CRT's 19.3%/96.3%/20.1% and its 95% CI from
  `results/risk_primary.csv`; the ECDSA K-threshold table from a live
  re-run of `analysis/risk_model.py`'s own
  `ecdsa_k_biased_table()` function; the cross-check's 96.3%/88.2%/100%
  figures from `results/crosscheck.md`; the banded lambda table from
  `results/risk_banded.csv`; the countermeasures table from
  `results/countermeasures.csv`; and the Ryan et al. comparison ratios
  recomputed directly from `analysis/risk_framing.py`'s own
  `ryan_comparison()` output recorded earlier this session.

### Claims still needing an independent source (flagged, not resolved)

These are carried over, unchanged, from `docs/notes/phase2_final_summary.md`'s
own open-items list -- Phase 3 did not add new unverified claims, but
restates them here since they now appear in paper text a reader could
cite directly:

1. The mbed TLS RSA-2048/ECDSA-P256 timing citation's board clock speed
   and library version are not confirmed on the source page itself
   (stated as a limitation in Section~VI of the paper).
2. The EnduroSat OBC clock-speed citation was not independently
   re-verified via a web-fetch subagent this session (it was read and
   used in Phase 2 Task F; Phase 3 did not re-check it).
3. Owens et al.'s Ed25519 cycle counts are for an assembly-optimized
   implementation, a stated lower bound vs. this project's actual
   (unoptimized libsodium ref10) target.
4. ECDSA's K-biased lattice model is a targeted-fault scenario; no
   natural (random-fault) rate for nonce bias was measured, so this
   cannot be folded into the Poisson risk model the way RSA-CRT/Ed25519
   can.
5. RSA-CRT's measured conditional probabilities come from a reduced-size
   (15-bit prime) key, mixed with real-RSA-2048 $t_{\mathrm{sign}}$/$b_{\mathrm{bits}}$
   figures -- an intentional, stated methodological choice, not an error,
   but still a mixing a careful reader should be able to see clearly (it
   is stated in both Section~IV and Section~VI of the paper).
6. The novelty verdict in Section~III is bounded by incomplete coverage
   of IEEE Xplore, ACM DL, Google Scholar, and the full NDSS SpaceSec
   programs -- a manual database sweep is recommended before any venue
   submission.

## Build (Task 10)

MiKTeX was already installed on this machine (`C:\Users\sanja\AppData\Local\Programs\MiKTeX\miktex\bin\x64\pdflatex`),
so no WSL LaTeX toolchain install, sudo, or manual step was needed.
Built with `pdflatex` (pass 1) -> `bibtex` (zero warnings) -> `pdflatex`
(pass 2) -> `pdflatex` (pass 3, zero warnings, zero undefined
references). Output: `paper/main.pdf`, 10 pages. Build intermediates
(`.aux`/`.log`/`.bbl`/`.blg`/`.out`) are excluded from git via
`paper/.gitignore`; `main.pdf` itself is committed.

## Venues (Task 11)

See `docs/notes/venues.md`. Three venues, each verified by fetching the
venue's own official page on 2026-12-24 (today): **ARES 2027**
(confirmed deadline March 11, 2027 AoE, no extension), **IEEE Access**
(rolling submission, no deadline, confirmed \$2,160 APC), and **NDSS
SpaceSec 2027** (the single best topical fit, scheduled for March 22,
2027, but its own page states "More details will be shared soon" with no
deadline published yet -- reported honestly as unconfirmed rather than
guessed). FDTC 2026's deadline (June 30, 2026) has already passed; FDTC
2027's CFP was not found published yet.

## Everything committed and pushed this phase

1. Phase 3 Section 1 (skeleton + abstract/intro) + bib additions
2. Phase 3 Section 2 (background/threat model)
3. Phase 3 Section 3 (related work)
4. Phase 3 Section 4 (methodology)
5. Phase 3 Section 5 (results)
6. Phase 3 Section 6 (limitations)
7. Phase 3 Section 7 (conclusion/future work)
8. Self-review citation fixes + compiled PDF

This document and `docs/notes/venues.md` are committed in the final
commit of this phase.

## No manual action needed

Phase 3 required no new sudo/account/manual step: MiKTeX was already
installed, so the anticipated "STOP and give install instructions for a
WSL LaTeX toolchain" branch was not needed.

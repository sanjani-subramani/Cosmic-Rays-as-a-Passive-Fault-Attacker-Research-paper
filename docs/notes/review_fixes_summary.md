# Reviewer fixes (2026-12-24)

Eight reviewer-driven fixes applied to the Phase 3 draft, each verified
against a source CSV or a freshly re-read source page/PDF before being
written into the paper. Committed one at a time (commits `a4e9ac2`
through `33ddae5`/`fb23257`, see `git log`), then a full self-review
re-run and PDF rebuild.

## Fix 1: abstract architecture accuracy

The abstract said "emulated ARM Cortex-M hardware" for all four
algorithms. Only RSA-CRT ran bare-metal Cortex-M (Unicorn); ECDSA,
Ed25519 and ML-DSA-44 ran as ARM-Linux user-mode binaries (QEMU-ARM),
exactly as Section 4 already stated. Reworded the abstract to name both
emulators and which target used which.

## Fix 2: honest confidence interval on RSA-CRT's 19.3%

The old 95% CI, [18.8%, 19.6%], was computed by taking the Wilson
interval on P(exploit|invalid) (n=401, the observed invalid count) and
rescaling it by the point estimate of P(invalid|fault) -- holding 401
fixed and understating sampling uncertainty. `analysis/risk_framing.py`
now computes the Wilson interval directly on the whole 2,000-trial count
(386/2,000), giving **[17.6%, 21.1%]**. The old conditional CI is kept in
`results/risk_primary.csv` as `ci95_low_conditional`/`ci95_high_conditional`,
explicitly labeled, for transparency; the new unconditional one is
`ci95_low_unconditional`/`ci95_high_unconditional`. Updated everywhere
this number appeared: abstract, Table I, Results prose (now explaining
the distinction), and the conclusion.

## Fix 3: small-n zeros get a one-sided upper bound, never "immunity"

ECDSA (0/8 invalid) and Ed25519 (0/40 invalid) reported bare "0.0%".
Added a one-sided 95% Wilson upper bound for each, computed over the
**full fault-trial count** (400 and 200, not just the smaller
invalid-count denominator) via a new `one_sided_upper95_unconditional`
column in `results/risk_primary.csv`: **0.7% for ECDSA, 1.3% for
Ed25519**. These appear in Table I (with a `$^\dagger$` footnote stating
explicitly that 0.0% is an observed count, not a claim of immunity), the
abstract, Results prose, and the conclusion.

We judged increasing the ECDSA/Ed25519 trial counts (the fix's "if
quick" option) as **not quick enough to do safely**: the campaign script
(`harness/qemu_inject_c2.py`) regenerates its whole output CSV in one
deterministic pass for all five QEMU targets at once (ECDSA-det,
ECDSA-hedged, Ed25519-det, ML-DSA-det, ML-DSA-hedged), so enlarging it
would shift multiple already-fact-checked numbers across the entire
paper (abstract's "200 real random-fault trials," Table I's n_fault_trials
column, Figure 1/2's source data, cross-check tables) simultaneously,
requiring a full re-audit of every section rather than a quick,
localized change. The one-sided upper bound fully satisfies the fix's
core ask -- visible small-sample uncertainty, no implied immunity --
without that risk.

## Fix 4: soften the GEO/lunar annual-risk headline

Table III's GEO/lunar banded lambda spans ~0.1 to ~990
signatures/year -- a 10,000x range driven entirely by the signing-rate
assumption. The "roughly ten times per year" sentence read as a risk
estimate despite that width. Reworded to lead with the band's own
10,000x spread and present the typical-scenario figure as illustrating
the composition method, not a standalone estimate -- the per-fault
number in Table I remains the number we stand behind.

## Fix 5: position the risk formula as a known method, not a novel one

Added `hoque2017seemitigation` (Hoque, Ait Mohamed, Savaria, *Journal of
Applied Logic*, 2017, arXiv:1701.03836) to `references.bib`, verified by
directly reading the paper's own PDF: its Eq. (6) is exactly
$\lambda_{component} = \lambda_{bit} \times \text{critical bits}$, with
$\lambda_{bit}$ from CREME96 radiation cross-sections for a Xilinx
Virtex-5 in HEO/LEO orbit. Added a paragraph to Section 4's risk-model
subsection stating this composition is the standard space SEU
mission-rate estimation method from reliability engineering, citing that
paper, and that this project's contribution is applying the known method
to cryptographic signing-key leakage for the first time -- not inventing
the formula.

## Fix 6: preempt Gutmann's RSA-CRT framing

Re-read Gutmann's slides (`gutmann_radiation`, already cited) directly:
they state "RSA has a fault problem in the RSA-CRT computation if you
sign the exact same message twice" and "this essentially never occurs"
in deployed protocols. Added a paragraph in Related Work noting this
describes a *different* attack variant (comparing a correct and faulty
signature of the same message) from the classic
Boneh-DeMillo-Lipton/Bellcore gcd attack this paper implements, which
needs no repeated message at all -- one faulty signature plus the
already-public message it signs is enough to factor the modulus.
Sullivan et al. and Ryan et al. recovered real keys in the wild under
exactly that single-fault precondition. This paper therefore answers the
risk Gutmann's slides describe as negligible, rather than contradicting
that position.

## Fix 7: two adjacent-work citations

Added, each verified by directly reading its own page:
- `esa2021cryptic`: ESA's Cryptographic ICE Cube (CryptIC) experiment, 22
  months on the ISS, testing two approaches to *surviving* radiation-
  induced key corruption (re-keying; redundant FPGA key copies).
- `dana2025logicalmaneuvers`: "Logical Maneuvers: Detecting and
  Mitigating Adversarial Hardware Faults in Space" (arXiv:2501.13894,
  SpaceSec workshop paper), detecting/recovering from *permanent*
  hardware faults on a satellite RISC-V processor.

Both are real, measured space-fault studies positioned explicitly as
adjacent to, not overlapping with, this paper's question: neither
quantifies whether a single transient fault during one signature
computation leaks that signature's private key to a passive observer.

## Fix 8: novelty caveat (verification only, no change needed)

Confirmed the novelty verdict in Related Work still states explicitly
that IEEE Xplore, the ACM Digital Library, and Google Scholar were not
searched directly, and that a manual database sweep is recommended
before any venue submission. This was never removed in Phase 3's draft;
no edit was needed.

## Self-review re-run (after all eight fixes)

- Every `\cite{}` key cross-checked against `references.bib` in both
  directions: zero orphans either way (3 new keys all now cited; the
  check was re-run after Fix 7, the last citation-adding fix).
- Every `\ref{}` cross-checked against its `\label{}`: all resolve.
- Rebuilt `main.pdf`: pdflatex -> bibtex (zero warnings) -> pdflatex x2
  (zero warnings, zero undefined references on the final pass). 11
  pages (grew from 10 after the added Related Work and Methodology
  paragraphs). Visually spot-checked the abstract, Table I, Section 4.E,
  and the banded-risk page -- all render as intended.

## Claims still needing an independent source (unchanged from Phase 3)

Carried over, unchanged, from `docs/notes/phase3_summary.md`: the mbed
TLS benchmark's unconfirmed clock speed/library version; the EnduroSat
clock-speed citation (not independently re-verified this session); and
the literature search's stated coverage limits (Fix 8). No new
unverified claims were introduced by these eight fixes -- every new
number and citation was re-derived from a source CSV or re-read directly
from its source page/PDF before being written.

# Added references: 7 IEEE Transactions citations (2026-12-24)

Per a reviewer-driven follow-up request, 7 candidate IEEE Transactions references were
verified and added to `docs/literature/references.bib`, then used to strengthen specific
claims in the paper. No measured or modeled number was changed in this pass -- citations
and wording only.

## Verification method

All 7 bibliographic details (title, author order, journal, volume, issue, page range,
year, DOI) were confirmed by querying the Crossref API
(`https://api.crossref.org/works?query.bibliographic=...`) and reading the exact JSON
record, except `hansen2007onorbit` and `hoffmann2021armory`, which were confirmed via a
direct WebSearch that already surfaced the exact DOI and page range (Crossref was not
needed for those two). DBLP and a direct IACR ePrint fetch were tried first and both
blocked (DBLP: Anubis bot-protection; ePrint: HTTP 403), so Crossref was used instead.
Every entry below lists its verification source in its own `note` field in the `.bib`
file.

For two papers specifically relevant to the GEO-corroboration claim
(`pinto2023alphasat`, `hansen2007onorbit`), an attempt was made to also read their actual
numeric SEU-rate figures (to check order-of-magnitude agreement with this project's own
SPENVIS-modeled GEO rate, `SPENVIS2026_GEO` in `data/radiation/seu_rates.csv`,
4.5739e-3 upsets/bit/day). Both papers are behind IEEE Xplore access controls that
returned no content to automated fetches, so that quantitative comparison could not be
done. Per the review instruction ("if you cannot verify consistency, cite them as
available real data without claiming agreement"), the paper's Limitations section cites
both papers as available real GEO/on-orbit data **without** asserting order-of-magnitude
consistency.

## The 7 new entries

| Key | Paper | Venue | Verified via |
|---|---|---|---|
| `pinto2023alphasat` | Pinto et al., "Parametric Evaluation of the SEE Rate on the SEU and SEL Monitors Aboard the Alphasat Using the IRPP Model" | IEEE Trans. Nuclear Science, 70(8):1821-1828, 2023, DOI 10.1109/TNS.2023.3239536 | Crossref |
| `gobatto2025cortexm` | Gobatto et al., "Early Radiation-Induced Soft-Error Assessment of Arm Cortex-M SoCs Through Fault Injection" | IEEE Trans. Device and Materials Reliability, 25(1):45-53, 2025, DOI 10.1109/TDMR.2024.3501193 | Crossref |
| `hansen2007onorbit` | Hansen et al., "Correlation of Prediction to On-Orbit SEU Performance for a Commercial 0.25-um CMOS SRAM" | IEEE Trans. Nuclear Science, 54(6):2525-2533, 2007, DOI 10.1109/TNS.2007.908787 | WebSearch |
| `harboesorensen2008proba2` | Harboe-Sorensen et al., "From the Reference SEU Monitor to the Technology Demonstration Module On-Board PROBA-II" | IEEE Trans. Nuclear Science, 55(6):3082-3087, 2008, DOI 10.1109/TNS.2008.2006896 | Crossref |
| `wang2025keccak` | Wang et al., "Mind the Faulty Keccak: A Practical Fault Injection Attack Scheme Applied to All Phases of ML-KEM and ML-DSA" | IEEE Trans. Information Forensics and Security, 20:10035-10050, 2025, DOI 10.1109/TIFS.2025.3607242 | Crossref |
| `li2023ecdsaroundcounter` | Li et al., "Easily Overlooked Vulnerability in Implementation: Practical Fault Attack on ECDSA Round Counter" | IEEE Trans. Computer-Aided Design of Integrated Circuits and Systems, 42(8):2461-2474, 2023, DOI 10.1109/TCAD.2022.3231814 | Crossref |
| `hoffmann2021armory` | Hoffmann, Schellenberg, Paar, "ARMORY: Fully Automated and Exhaustive Fault Simulation on ARM-M Binaries" | IEEE Trans. Information Forensics and Security, 16:1058-1073, 2021, DOI 10.1109/TIFS.2020.3027143 | WebSearch |

Note: the user's original draft for `harboesorensen2008proba2` listed Harboe-Sorensen
first among the authors; Crossref's own JSON record confirms this author order exactly,
resolving an author-order question raised during verification. The user's original draft
for `li2023ecdsaroundcounter` gave year 2023; Crossref confirms 2023 as the
issued/published-print year (the DOI prefix `10.1109/tcad.2022...` reflects an early
online-access date in 2022, a common IEEE pattern, but the journal's own issue year is
2023, matching the draft).

## Where each is used

1. **`paper/sections/06_limitations.tex`, GEO/lunar paragraph** -- cites
   `pinto2023alphasat` (real multi-year GEO in-flight SEU/SEL data) and
   `hansen2007onorbit` plus `harboesorensen2008proba2` (real on-orbit SRAM SEU data).
   Because neither GEO paper's own numeric rate was accessible this cycle, the paragraph
   explicitly does **not** claim order-of-magnitude agreement with our modeled GEO rate;
   it cites them as available real data and lists a device-specific, independently
   obtained GEO flight rate as future work.
2. **`paper/sections/06_limitations.tex`, device paragraph** -- cites
   `gobatto2025cortexm` as a real Arm Cortex-M radiation soft-error characterization that
   now exists in the literature; states we did not integrate its device-specific
   cross-section into this project's risk model this cycle, and lists that as future
   work (rather than leaving the prior flat NOT-FOUND framing unqualified).
3. **`paper/sections/04_methodology.tex`, start of Section IV.B ("Two independent
   emulators")** -- cites `hoffmann2021armory` as precedent that exhaustive,
   emulator-based fault simulation on real ARM-M binaries is an established,
   peer-reviewed methodology, supporting this project's own Unicorn/QEMU-ARM
   fault-injection approach.
4. **`paper/sections/03_related_work.tex`, "Fault attacks on the specific schemes this
   paper implements"** -- cites `li2023ecdsaroundcounter` alongside the existing ECDSA
   nonce-bias discussion (a further ECDSA fault vector, targeting the round counter
   rather than nonce bias), and `wang2025keccak` alongside the existing ML-DSA
   not-implemented fault-attack list (a further ML-DSA vector, targeting the Keccak
   sponge rather than the masking-vector-reuse precondition this project's own campaign
   targets).

## Self-review and build

- Citation cross-check re-run: every `\cite{}` key in the four `.tex` section files
  resolves against a `.bib` entry, and every `.bib` entry (all 34, old and new) is cited
  at least once. Clean both directions.
- `\ref{}`/`\label{}` cross-check: clean, no dangling references.
- PDF rebuilt (`pdflatex` -> `bibtex` -> `pdflatex` x2, MiKTeX toolchain already
  installed): builds cleanly with zero LaTeX warnings and zero undefined references.
- Visually spot-checked the rendered Related Work pages (new `li2023ecdsaroundcounter`
  and `wang2025keccak` citations render correctly, in-line with the surrounding prose).

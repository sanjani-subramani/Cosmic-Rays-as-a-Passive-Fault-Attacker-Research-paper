# Radiation data (RQ2 inputs)

Everything in `seu_rates.csv` is either read directly from a source I opened, or marked `NOT FOUND`. Nothing is guessed.

## What the columns mean (simple English)
- `upsets_per_bit_per_day`: how many bit flips you expect, per memory bit, per day. This is the single number RQ2 needs. Formula is shown in the `formula` column.
- `ecc`: yes = the memory had error-correcting code, so the number may be *residual* (errors that ECC could not fix) rather than raw flips.
- Rows whose value says "residual after ECC" are NOT raw SEU rates. Do not mix them with raw rates.

## Sources actually used
| ID | What it gives | How well verified |
|----|---------------|-------------------|
| LADBURY2013 (NASA NEPP report by Ladbury, Poivey, Gee, Barth, LaBel, Safren; first issued Dec 2002, updated Mar 2013) | XTE recorder: 250 upsets/day at 573 km (1996), 70/day at 520 km (2002); 512 Mbit memory. UOSAT-12 and Cassini residual error rates after ECC. | Full PDF text read, page numbers in CSV |
| BENTOUTOU2008 (IEEE NSS 2008, pp.2568-2570) | Alsat-1: typical rate 1 error bit per million bits per day in LEO; 80% single-bit | Abstract only (paywalled) |
| NOELDEKE2021 (Flying Laptop, Adv. Space Res.) | Exists, verified. Rates are NOT in the abstract. | Abstract only, numbers NOT FOUND |
| PINTO2024 (ESA Swarm article) | Qualitative: real rate below worst-case estimate; SAA protons dominate | News article only |

## Conversion
rate per bit per day = (upsets per day for the whole memory) / (number of bits in that memory).
Example: 250 / (512 x 2^20) = 4.66e-7. If "Mbit" meant 10^6 instead of 2^20 the result is 4.88e-7 (5% different).

## GEO and lunar: modeled, not measured (SPENVIS)
GEO and lunar have no published in-orbit measured SEU rate we could find (see `GEO_MEASURED`/`LUNAR_MEASURED` rows, still `NOT FOUND`). Instead, the user ran SPENVIS (ESA) on 23-Dec-2026 and the output is recorded as rows `SPENVIS2026_GEO` and `SPENVIS2026_LUNAR`.

These two rows are **MODELED, not measured**, and must always be labeled "modeled" in any table or figure that uses them, to keep them distinct from the real measured LEO rows above.

- Tool: SPENVIS 4.6.14.3590, model "Short-term SEU rates".
- Environment: ISO-15390 GCR, Solar Minimum (May 1996), ion range H-U; proton Bendel parameters A=4.88 MeV, B=7.09 MeV.
- Device: **DEFAULT**, SPENVIS's own built-in user-defined example device (Si, 38.70x38.70x2.00 um, Qc=1.13e-2 pC, SEU algorithm CREME) — **not a real Cortex-M part**, because no real Cortex-M SRAM cross-section exists yet (see `CORTEXM_XSECTION`, still `NOT FOUND`). This is the project's best available real, citable device model, not an invented number.
- Shielding: 0.25 cm Al equivalent.
- GEO orbit: circular, 35,786 km altitude, 0 deg inclination, magnetic shielding ON (quiet Stormer eccentric dipole). Total rate 4.5739e-3 upsets/bit/day (direct ionization 4.5101e-3 + proton-induced 6.3818e-5).
- Lunar orbit: SPENVIS has no native lunar/cislunar orbit option, so the GEO-altitude trajectory was reused as a free-space placeholder with magnetic shielding OFF (approximates deep-space GCR exposure; it is an approximation, not a true lunar-trajectory simulation). Total rate 4.6004e-3 upsets/bit/day (direct ionization 4.5362e-3 + proton-induced 6.4187e-5).

## Important caveats (risks for the paper)
1. XTE is 23 degree inclination: few cosmic-ray hits, mostly trapped protons. Not like a 500 km sun-synchronous orbit. Altitude matters a lot (3.6x change from 573 to 520 km).
2. These are old commercial SRAMs/DRAMs (1990s). A modern Cortex-M microcontroller SRAM cell has a different cross-section. We have **no** measured Cortex-M cross-section yet.
3. Rate in the *CPU registers and stack during signing* is a different quantity from rate in a bulk memory. RQ2 must state this assumption.
4. **LEO is measured (real in-orbit data). GEO and lunar are modeled (SPENVIS, default example device, not a real Cortex-M cross-section).** This distinction must be kept visible everywhere these numbers are used — never present GEO/lunar as measured.
5. NOT FOUND: measured GEO rate, measured lunar rate, Cortex-M cross-section, Flying Laptop numbers. See below.

## What you must do manually
### 1. Get the Flying Laptop paper (free path)
1. Open https://doi.org/10.1016/j.asr.2020.12.032 in your browser while on the VIT network or VIT library proxy (VIT subscribes to many Elsevier titles). If it asks, choose "Institutional login" and pick VIT.
2. Download the PDF and save it as `docs/literature/pdfs/noeldeke2021_flying_laptop.pdf` (that folder is not tracked by git; add it to .gitignore if you wish).
3. Tell me; I will extract the rate and add the row. Do the same for the Bentoutou paper (https://doi.org/10.1109/NSSMIC.2008.4774882) if you can, to get altitude and memory size.

### 2. Model GEO, lunar and LEO environments yourself (SPENVIS / CREME96 / OMERE)
These tools need registration, which I cannot do for you. Goal: predicted upsets/bit/day for a **reference SRAM cross-section** (Weibull parameters from a Cortex-M or SRAM test paper, once we have them) in three orbits, behind **2.5 mm Al** shielding.

**SPENVIS (ESA, free, web)**
1. Go to https://www.spenvis.oma.be and click "Register" (free account, email confirmation). Log in.
2. Create a new project. Choose "Spacecraft trajectory": for LEO select a circular orbit, altitude 500 km, inclination 97.4 degrees (sun-synchronous). Set start date and duration (1 year; also run a solar-maximum year and a solar-minimum year).
3. For GEO: circular, altitude 35,786 km, inclination 0. For lunar: SPENVIS has no native lunar orbit; use the "Interplanetary / GCR" environment (heliocentric, 1 AU) as a proxy and say so in the paper.
4. Radiation sources and effects: trapped protons (AP-8 or AP-9), trapped electrons (AE-8/AE-9), solar protons (e.g. ESP or JPL-91), GCR (ISO 15390). Shielding: "Slab shielding" 2.5 mm Aluminium.
5. SEU module: choose the Weibull cross-section option and enter the parameters (we will supply them). Output: upset rate per bit per day.
6. Export results as text or CSV, save to `data/radiation/spenvis/` with the run settings in a `.txt` next to it, and send them to me.

(The menu names above are from my knowledge of SPENVIS and may differ slightly; follow the on-screen labels and tell me if something differs.)

**CREME96 (Vanderbilt, free, needs approval)**
1. Go to https://creme.isde.vanderbilt.edu and request an account. Approval can take days.
2. Same orbits; use "Create orbit", "Create flux model", "Transport to device (2.5 mm Al = about 0.675 g/cm2)", then "Single event rates" with the Weibull inputs.

**OMERE (TRAD, free Windows software)**
1. Download from https://www.trad.fr/en/space/omere-software/ (registration form). Install and use the same orbit and shielding settings.

I have stopped the radiation modelling here and will wait for these outputs before building RQ2.

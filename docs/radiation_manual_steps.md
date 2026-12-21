# Manual steps: SPENVIS and CREME96, for GEO and lunar SEU rates

## Status check (from `data/radiation/seu_rates.csv`, as committed in Phase 1)

| Orbit | Real measured rate? | Row(s) |
|---|---|---|
| LEO | **YES, covered.** Two independent real measured rates: XTE (573 km / 520 km, 23 deg, 1996-2002) and Alsat-1 (altitude not stated, abstract-only). Flying Laptop and Swarm are verified-to-exist but paywalled/no-number-published (separate manual task, not SPENVIS/CREME96). | `LADBURY2013_XTE_1996`, `LADBURY2013_XTE_2002`, `BENTOUTOU2008_ALSAT1` |
| GEO | **NOT FOUND.** No real measured number was locatable by search (Leasat/CRRES papers exist but their numeric results were not opened). | `GEO_MEASURED` |
| Lunar / cislunar | **NOT FOUND.** No published in-orbit measurement found at all. | `LUNAR_MEASURED` |
| Cortex-M SRAM cross-section (ground test) | **NOT FOUND.** No Cortex-M-specific heavy-ion/proton test report located. | `CORTEXM_XSECTION` |

So GEO and lunar both need to be filled by **modeling** (SPENVIS and/or CREME96), not by a further literature search — nothing measured exists in the open literature that I could find. This is expected and is what SPENVIS/CREME96 are for.

## Important honesty note before you run anything
SPENVIS and CREME96 compute an upset rate from two inputs: (1) the **radiation environment** (trapped protons/electrons, solar particles, galactic cosmic rays, as a function of orbit and shielding), and (2) a **device cross-section curve** (how sensitive a specific memory part is to a given particle's energy/LET). We do **not** have a real, cited Cortex-M cross-section curve yet (`CORTEXM_XSECTION` is still NOT FOUND). So:

- **Use the tool's own built-in example/demo device** from its device library (both SPENVIS and CREME96 ship with Weibull cross-section parameters for real, previously-tested parts, used in their own tutorials). This is a real, citable (if old) device, not an invented number — just note in your result which example device name/part number the tool shows on screen, so I can cite it correctly.
- Do **not** type in a Cortex-M cross-section by hand or guess one — if the tool asks for cross-section parameters and you don't have real ones, pick its built-in example and tell me which one it was.
- The output will therefore be labeled in our CSV as "**modeled, device = [whatever the tool's example device was]**", not as "Cortex-M measured". That's the honest label until we find real Cortex-M test data (separate task, still open).

## Menu names below are my best knowledge and may be slightly off (these tools' UIs change between versions) — **follow whatever is actually on your screen**, and if a label doesn't match, pick the closest option and tell me what you actually saw, so I can double check nothing was misread as a real measurement when it's a model, or vice versa.

---

## Tool 1: SPENVIS (ESA) — do this one first, it's free and doesn't need approval

1. Go to **https://www.spenvis.oma.be**. Click **"Register"** (top right or on the login page). Fill in the free account form (institution: VIT Chennai or similar) and confirm your email. Log in.
2. Click **"New project"** (or "Projects" → "New"). Give it a name, e.g. `cosmic-fault-geo-lunar`.
3. **Orbit definition** (left-hand menu, something like "Trajectories" or "Orbit generator"):
   - **Run 1 — GEO:** choose a **circular orbit**, altitude **35,786 km**, inclination **0 degrees**. Duration: **1 year**. If it asks for an epoch/start date, pick a recent date (e.g. 1 Jan of this year) — note it down, it affects solar-cycle phase.
   - **Run 2 — Lunar:** SPENVIS has no native "lunar orbit" option. Use its **interplanetary / 1 AU heliocentric** environment option instead (sometimes under "GCR" or "Interplanetary"), and clearly write down that this is being used as a **proxy for lunar/cislunar** (outside Earth's magnetosphere, so trapped protons/electrons don't apply — only GCR and solar particles do). Tell me exactly which menu option you picked.
4. **Radiation sources/models** (left menu, "Radiation sources" or similar): select
   - Trapped protons: **AP-8** (or AP-9 if offered) — for GEO run only (skip for the lunar/interplanetary run, trapped belts don't apply there).
   - Trapped electrons: **AE-8** (or AE-9) — GEO run only.
   - Solar protons: **ESP** or **JPL-91** (whichever is offered).
   - Galactic cosmic rays: **ISO 15390** (or the CREME-based GCR model if that's what SPENVIS offers) — for both runs.
5. **Shielding**: choose **"Slab shielding"**, thickness **2.5 mm**, material **Aluminium**.
6. **Effect = SEU**: under "Radiation effects" pick the **SEU / Single Event Effects** module. It will ask for a device cross-section — pick the **built-in example device** (do not type numbers by hand). Write down the exact device name/part shown.
7. Run it. Look at the output for something like "**upset rate**" — note the units (per bit per day, per device per day, etc.) and the exact number.
8. **Export**: save/download the results page (CSV, text, or screenshot if no export button) to a file. Send me: (a) the exported file or the exact numbers shown, (b) the orbit parameters you entered, (c) the device name from step 6, (d) the date you ran it (SPENVIS run date), (e) the epoch/start date from step 3.

---

## Tool 2: CREME96 / CREME-MC (Vanderbilt) — needs account approval, can take a few days

1. Go to **https://creme.isde.vanderbilt.edu**. Click to **request an account / register**. Fill the form; wait for approval email (this can take a few days — start this one now even though you'll do SPENVIS first).
2. Once approved, log in. Use the **"SEU/SEL Rates"** or **"Single Event Effects"** tool (menu names vary by version — look for something about single-event rates, not just the flux calculator).
3. **Create an orbit**:
   - **Run 1 — GEO:** circular, altitude **35,786 km**, inclination **0 degrees**.
   - **Run 2 — Lunar:** use CREME96's **"1 AU" / interplanetary GCR+SPE environment** (again, as a cislunar proxy — trapped belts don't apply). Note exactly which option you picked.
4. **Transport through shielding**: **2.5 mm Aluminium** slab (CREME96 may want this in g/cm², i.e. 2.5 mm Al ≈ 0.675 g/cm² — if it asks for g/cm², use that value and tell me which unit you entered).
5. **Device**: again, use the tool's **built-in example SRAM device** cross-section (do not invent numbers). Note the device name.
6. Run **"Single event rates"**. Record the **upset rate** output (units and number).
7. Send me the same five things as for SPENVIS (numbers/units, orbit params, device name, run date, epoch/environment settings — e.g. solar minimum/maximum/worst-case, whichever CREME96 asks you to choose; note which one).

---

## What I'll do once you send me the results
For each run you send, I will add a row to `data/radiation/seu_rates.csv` with:
- `source_id` = `SPENVIS_GEO_<date>` / `SPENVIS_LUNAR_<date>` / `CREME96_GEO_<date>` / `CREME96_LUNAR_<date>`
- the orbit, device (as you report it from the tool), the rate and unit exactly as shown
- `notes` stating clearly: "Modeled output from [tool, version if shown], run on [date you ran it] by [you], using the tool's built-in example device (NOT a measured Cortex-M cross-section — see CORTEXM_XSECTION row, still NOT FOUND). Not a real in-orbit measurement."

If you cannot complete one of these (e.g., CREME96 approval doesn't come through), tell me and that orbit's row stays `rate unavailable`, reported as a limitation in the paper, not filled with a guess.

**STOPPING HERE as instructed. Waiting for your SPENVIS/CREME96 results before continuing to Task B.**

# Workload data: how often do spacecraft sign things?

**Honest result: no published figure found.** Rows W1 to W5 in `workload.csv` hold what is evidenced; rows S1 to S3 are *assumptions* for a sensitivity sweep, not data.

## What I learned (simple English)
1. **The main space link-security standard (CCSDS 355.0-B-2, SDLS) does not use digital signatures.** It uses a shared-secret MAC. So a satellite signing messages with RSA/ECDSA/ML-DSA is not "standard practice"; it is an emerging design. I read the whole PDF text for the words "signature", "ECDSA" and "asymmetric": none appear.
2. **Where a satellite would sign:** the one concrete example found is Sandia's concept of signing every captured image with an on-orbit private key (Crosby and Brenning, SmallSat 2022). It is a concept deck, with no signatures-per-day number. Other items from searches (an ESA-hosted post-quantum PKI paper, a patent about satellite-generated signing keys, three 2026 arXiv preprints) were seen only as snippets and are NOT cited.
3. **Commands uplinked to satellites** are usually verified, not signed, by the satellite. A fault during verification does not leak the satellite's private key. Our attack only applies when the satellite is the signer.

## What this means for the paper (risk)
The threat model must say clearly: "a satellite that signs downlinked data (images, telemetry attestations, firmware-integrity reports, PKI/certificate operations)". Reviewers may challenge how common that is. Mitigation: report RQ2 as probability per year **as a function of signatures per year**, and show where realistic missions fall once we find evidence.

## What you could do manually
- Search IEEE Xplore / ACM DL for: "signed telemetry satellite", "onboard digital signature CubeSat", "NASA SDLS implementation key management ECDSA", "Galileo OSNMA" (note OSNMA's signature is made on the ground), and send me promising PDFs.
- Check Crosby and Brenning's SmallSat 2022 paper (not only slides) for images/day.

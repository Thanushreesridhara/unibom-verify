# Pitch: UniBOM-Verify (video, target 4:30, 8 slides)

Use the official hackathon Google Slides template. Spoken script at about 130 words per minute. Every number below
comes from `results/` (synthetic test split: 60 bundles, 94 ground-truth findings; real-firmware and evasion results in `results/`). Say "synthetic benchmark" out loud when you show results.

---
## Slide 1: The problem (0:00-0:35)
- BOMs are declarations, not evidence
- Software, crypto and AI components all need one
- Nobody checks them against the device

**Script.** Every connected device should come with bills of materials: an SBOM for software, a CBOM for cryptography, and an AI-BOM for models. But a bill of materials is only a claim. Generators build it from metadata, and almost nobody checks whether the digest, the version, the key size or the runtime it lists is really on the device. I'm Thanushree, and this is UniBOM-Verify.

## Slide 2: What is missing today (0:35-1:05)
- Tools check one BOM at a time
- Contradictions between BOMs stay invisible
- Example: CBOM says TLS 1.3, SBOM lists OpenSSL 1.0.2

**Script.** Today the three BOMs are checked in isolation, if at all. A schema validator checks only structure. So when a CBOM says TLS 1.3 and the SBOM lists OpenSSL 1.0.2, each file looks fine alone, and the contradiction slips through.

## Slide 3: Approach (1:05-1:45)
- Unpacked device filesystem plus three CycloneDX 1.6 BOMs
- Extract evidence, normalise, check each BOM against the device; one cross-BOM check
- Static only: no model is ever loaded or executed

**Script.** UniBOM-Verify takes an unpacked device filesystem and the three CycloneDX BOMs. It extracts static evidence: packages, binary version strings, model headers, certificates and configuration. It normalises names and versions and checks each BOM against the evidence. One check, a TLS claim in the CBOM against the OpenSSL version in the SBOM, reads two BOMs. Pickle files are only scanned, never loaded.

## Slide 4: Taxonomy and honesty about automation (1:45-2:25)
- 17 fault classes: Track 2 list plus shadow models, GGUF claims, post-quantum claims
- Plus one informational class: quantum-vulnerable crypto (RSA, EC, DH), for migration planning
- CONFIRMED: deterministic evidence
- REVIEW: heuristic. UNVERIFIABLE: evidence not accessible

**Script.** We define seventeen fault classes, from missing components and weak crypto to unsafe pickles. An eighteenth, informational class lists every RSA, elliptic-curve and Diffie-Hellman asset for post-quantum migration planning. It does not say those algorithms are broken today. Every finding carries a status. Confirmed means deterministic evidence. Review means a human should look. Unverifiable means the evidence is encrypted or opaque, and we say so instead of guessing. One check reads two BOMs, which no single-BOM tool can make.

## Slide 5: Benchmark and baselines (2:25-3:05)
- Seeded synthetic benchmark, ground truth, dev/test split
- Rules frozen by git tag before the test split; revised after real firmware exposed failures, then frozen again
- Baselines: Syft diff, Grype, picklescan, crypto stand-in

**Script.** We built a seeded synthetic benchmark with ground truth. Rules were developed on a dev split, frozen with a git tag, and tested once. They then failed on real OpenWrt firmware, so we fixed them, froze the revised rules under a new tag, and ran a fresh test split once. Baselines are Syft plus a diff, Grype, picklescan, a crypto stand-in we wrote, and their union. Everything here is synthetic.

## Slide 6: Results (3:05-3:50)
- Classes a baseline can emit (51 findings, fresh synthetic split): UniBOM 51 of 51, interval [0.93, 1.00]; union of baselines 27 of 51, [0.40, 0.66]
- Held-out Ubuntu Base image (Debian family): 0 false alarms on 101 packages
- Real OpenWrt: verification 0.18 s, 35-43 MiB (Syft generates an SBOM: not like-for-like)
- Revised rules tuned on OpenWrt failures; 5 of 7 development evasion cases caught (tuned on them)

**Script.** On a fresh synthetic split, in the classes where a baseline can emit findings, UniBOM-Verify finds fifty-one of fifty-one, with a ninety-five percent interval from 0.93 to 1.00. The union of Syft, picklescan and our crypto stand-in finds twenty-seven of fifty-one, interval 0.40 to 0.66. Now the real data. Our first frozen rules found none of the injected faults on real OpenWrt firmware. We fixed the causes, so the revised rules find eighty-one of eighty-one version differences and forty-five of forty-five injected faults, but we tuned them on those failures. On one held-out Ubuntu Base image, a Debian-family system, they raised zero false alarms on one hundred and one packages. On OpenWrt, verification takes under a fifth of a second and about forty megabytes; Syft generates an SBOM instead, so that is not a like-for-like comparison. Five of seven development evasion cases are caught, and we tuned on those too.

## Slide 7: Demo, one cross-BOM finding (3:50-4:15)
- `python -m unibom verify examples/dev-0001`
- C14: CBOM claims TLS 1.3, SBOM lists OpenSSL 1.0.2u
- Disappears with `--no-cross`

**Script.** Here is the demo. We run one command on an example device. The report flags a cross-BOM contradiction: the CBOM claims TLS 1.3, while the SBOM lists OpenSSL 1.0.2. Switch off the cross-BOM rules and this finding disappears. The exit code is non-zero on confirmed findings, so it can gate a CI pipeline.

## Slide 8: Limits, impact, call to action (4:15-4:30)
- Synthetic benchmark; unpacked rootfs; static only
- Real files: three OpenWrt images, three public models, a Debian image; one firmware family
- Open source, MIT: add devices, formats and rules

**Script.** The limits: the benchmark is synthetic, so this is not a real-world detection rate. Our extractors matched sha256sum and the official readers on three public models, and Syft's package list on a Debian Python image. That is a small sample. Manufacturers, auditors and buyers could run this on every release. It exports a CycloneDX VEX document and is open source under MIT. Add your own device, format or rule.

---
## Recording notes
- Script is about 586 words (about 4.5 minutes at 130 words per minute), measured on the script lines; the limit is 5:00.
- Do not say "detection rate on real devices". Do not call the crypto baseline an existing tool.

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
- Extract evidence, normalise, apply rules, then cross-BOM rules
- Static only: no model is ever loaded or executed

**Script.** UniBOM-Verify takes an unpacked device filesystem and the three CycloneDX BOMs. It extracts static evidence: packages, binary version strings, model headers, certificates and configuration. It normalises names and versions, checks each BOM against the evidence, then checks the BOMs against each other. Pickle files are only scanned, never loaded.

## Slide 4: Taxonomy and honesty about automation (1:45-2:25)
- 17 fault classes: Track 2 list plus shadow models, GGUF claims, post-quantum claims
- Plus one informational class: quantum-vulnerable crypto (RSA, EC, DH), for migration planning
- CONFIRMED: deterministic evidence
- REVIEW: heuristic. UNVERIFIABLE: evidence not accessible

**Script.** We define seventeen fault classes, from missing components and weak crypto to unsafe pickles. An eighteenth, informational class lists every RSA, elliptic-curve and Diffie-Hellman asset for post-quantum migration planning. It does not say those algorithms are broken today. Every finding carries a status. Confirmed means deterministic evidence. Review means a human should look. Unverifiable means the evidence is encrypted or opaque, and we say so instead of guessing. Three classes are cross-BOM checks, which no single-BOM tool can make.

## Slide 5: Benchmark and baselines (2:25-3:05)
- Seeded synthetic benchmark, ground truth, dev/test split
- Rules frozen by git tag before the test split; revised after real firmware exposed failures, then frozen again
- Baselines: Syft diff, Grype, picklescan, crypto stand-in

**Script.** We built a seeded synthetic benchmark with ground truth. Rules were developed on the dev split, frozen with a git tag, and the test split was run once. Then we tried those rules on real OpenWrt firmware, and they failed. We fixed the causes, froze the revised rules under a new tag, and ran a fresh test split once. We compare with Syft plus a diff, Grype, picklescan, a crypto script we wrote as a stand-in, and their union. All devices and advisories are synthetic.

## Slide 6: Results (3:05-3:50)
- Fresh synthetic test split: 94 of 94 found, 0 false positives; union of baselines: 27 of 94
- Real OpenWrt images: 81 of 81 version differences, 45 of 45 injected faults (initial rules: 0 and 0)
- Evasion cases: 5 of 7 caught; the other 2 cannot be caught statically

**Script.** On a fresh synthetic test split, UniBOM-Verify finds ninety-four of ninety-four ground-truth findings with no false positives. The union of the best single-domain baselines finds twenty-seven. Without normalisation there are six hundred and eighty-four false positives. Now the honest part. Our first frozen rules scored well on synthetic data but found none of the injected faults on real OpenWrt firmware. We fixed the causes. The revised rules find eighty-one of eighty-one version differences and forty-five of forty-five injected faults, on a small sample of one firmware family, and we tuned them after seeing the failures. Of seven hand-built evasion cases, five are caught; the other two need an author who controls both claim and evidence, which static checks cannot detect.

## Slide 7: Demo, one cross-BOM finding (3:50-4:15)
- `python -m unibom verify examples/dev-0001`
- C14: CBOM claims TLS 1.3, SBOM lists OpenSSL 1.0.2u
- Disappears with `--no-cross`

**Script.** Here is the demo. We run one command on an example device. The report flags a cross-BOM contradiction: the CBOM claims TLS 1.3, while the SBOM lists OpenSSL 1.0.2. Switch off the cross-BOM rules and this finding disappears. The exit code is non-zero on confirmed findings, so it can gate a CI pipeline.

## Slide 8: Limits, impact, call to action (4:15-4:30)
- Synthetic benchmark; unpacked rootfs; static only
- Real files: three OpenWrt images, three public models, a Debian image; one firmware family
- Open source, MIT: add devices, formats and rules

**Script.** The limits are clear: the benchmark is synthetic, so this is not a real-world detection rate. As checks on real files, our extractors matched sha256sum and the official readers on three public models, matched Syft's package list on a Debian Python image, and handled three OpenWrt images. That is a small sample, not detection rates. Manufacturers, auditors and buyers could run this on every release. It exports a CycloneDX VEX document and is open source under MIT. Add your own device, format or rule.

---
## Recording notes
- Script is about 574 words (about 4.4 minutes at 130 words per minute), measured on the script lines; the limit is 5:00.
- Do not say "detection rate on real devices". Do not call the crypto baseline an existing tool.

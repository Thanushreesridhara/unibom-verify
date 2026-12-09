# Pitch: UniBOM-Verify (video, target 4:30, 8 slides)

Use the official hackathon Google Slides template. Spoken script at about 130 words per minute. Every number below
comes from `results/` (synthetic test split: 60 bundles, 100 ground-truth findings). Say "synthetic benchmark" out loud when you show results.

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

**Script.** Today the three BOMs are checked in isolation, if at all. A schema validator only checks structure. An SBOM generator knows packages but not the crypto claims. So when a CBOM says TLS 1.3 and the SBOM lists OpenSSL 1.0.2, each file looks fine on its own, and the contradiction slips through.

## Slide 3: Approach (1:05-1:45)
- Unpacked device filesystem plus three CycloneDX 1.6 BOMs
- Extract evidence, normalise, apply rules, then cross-BOM rules
- Static only: no model is ever loaded or executed

**Script.** UniBOM-Verify takes an unpacked device filesystem and the three CycloneDX BOMs. It extracts static evidence: packages, version strings in binaries, model file headers, certificates and configuration. It normalises names, versions and licences, checks each BOM against the evidence, and then checks the BOMs against each other. Pickle files are only scanned, never loaded.

## Slide 4: Taxonomy and honesty about automation (1:45-2:25)
- 17 classes: Track 2 list plus shadow models, GGUF claims, post-quantum claims
- CONFIRMED: deterministic evidence
- REVIEW: heuristic. UNVERIFIABLE: evidence not accessible

**Script.** We define seventeen classes: missing components, wrong versions, weak crypto, missing model metadata, runtime mismatches, unsafe pickles, and more. Every finding carries a status. Confirmed means deterministic evidence. Review means a human should look. Unverifiable means the evidence is encrypted or opaque, and we say so instead of guessing. Three classes are cross-BOM checks: the AI runtime against the SBOM, the CBOM against the configuration and the SBOM, and a post-quantum claim against the actual key exchange setting. Those are the checks no single-BOM tool can make.

## Slide 5: Benchmark and baselines (2:25-3:05)
- Seeded synthetic benchmark, ground truth, dev/test split
- Rules frozen by git tag before the test split
- Baselines: Syft diff, Grype, picklescan, crypto stand-in

**Script.** We built a seeded synthetic benchmark with ground truth. Rules were developed on the dev split, frozen with a git tag, and the test split was run once. We compare with Syft plus a diff, Grype, picklescan, and a crypto script we wrote as a stand-in, plus the union of them. All devices and advisories are synthetic.

## Slide 6: Results (3:05-3:50)
- UniBOM-Verify: 99 of 100 found, 0 false positives (synthetic test split)
- Union of single-domain baselines: 24 of 100
- No normalisation: 706 false positives

**Script.** On our synthetic test split, UniBOM-Verify finds ninety-nine of one hundred ground-truth findings with no false positives. The union of the best single-domain baselines finds twenty-four. Turning normalisation off creates seven hundred and six false positives. The one miss is a flaw in our generator, which we report as it came out. Turning off the cross-BOM rules loses three true positives on this split. These devices are small, so we treat timings as indicative only.

## Slide 7: Demo, one cross-BOM finding (3:50-4:15)
- `python -m unibom verify examples/dev-0001`
- C14: CBOM claims TLS 1.3, SBOM lists OpenSSL 1.0.2u
- Disappears with `--no-cross`

**Script.** Here is the demo. We run one command on an example device. The report flags a cross-BOM contradiction: the CBOM claims TLS 1.3, while the SBOM lists OpenSSL 1.0.2. Switch off the cross-BOM rules and this finding disappears. The exit code is non-zero whenever something is confirmed, so the tool can gate a CI pipeline, and the JSON report can feed other tools.

## Slide 8: Limits, impact, call to action (4:15-4:30)
- Synthetic benchmark; unpacked rootfs; static only
- Real files: extraction checked on three public models and a Debian image
- Open source, MIT: add devices, formats and rules

**Script.** The limits are clear: the benchmark is synthetic, so this is not a real-world detection rate. As a sanity check on real files, our extractors matched sha256sum and the official readers on three public models, and matched Syft's package list on a Debian Python image. That shows extraction works, not detection rates. Manufacturers, auditors and buyers could run this on every firmware release. It is open source under MIT, built to plug into a continuous pipeline. Try it, and add your own device, format or rule.

---
## Recording notes
- Script is about 537 words (about 4:08 at 130 words per minute), measured on the script lines; the limit is 5:00.
- Do not say "detection rate on real devices". Do not call the crypto baseline an existing tool.

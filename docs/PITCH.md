# Pitch: UniBOM-Verify (video, target 4:47, 9 slides)

Use the official hackathon Google Slides template. Spoken script at about 130 words per minute. Every number comes from
`results/`: synthetic results from `v5/test/`, EMBA from `emba/`, real images from `v5/`, post-hoc and unseen-image
results from `v6-posthoc/` and `v7-posthoc/`, OpenWrt from `real_firmware_v*.json`, evasion from `v4/evasion.md`.

---
## Slide 1: The problem (0:00-0:22)
- A bill of materials is a claim
- Software (SBOM), cryptography (CBOM), AI models (AI-BOM)
- Is it true for the device?

**Script.** Connected devices come with bills of materials: for software, for cryptography, and for AI models. But a bill of materials is only a claim. The question is whether it is true for the device in front of you. I'm Thanushree, and this is UniBOM-Verify, built with Guru Karthik.

## Slide 2: A contradiction nobody sees (0:22-0:40)
- CBOM: the device uses TLS 1.3
- SBOM: it ships OpenSSL 1.0.2
- Each file is valid; together they are impossible

**Script.** Here is an example. The CBOM says the device uses TLS 1.3. The SBOM says it ships OpenSSL 1.0.2, which cannot do TLS 1.3. Each file passes a schema check. Only reading both shows that something is wrong.

## Slide 3: How it works (0:40-1:04)
- Evidence from the unpacked filesystem, static only
- Each BOM against the device, and against each other
- CONFIRMED, REVIEW or UNVERIFIABLE

**Script.** The tool reads the unpacked filesystem: packages, binaries, model files, certificates and configuration. Nothing is executed and no model is loaded. It compares each BOM with that evidence and the BOMs with each other. Every finding says how sure it is: confirmed, needs review, or unverifiable, when the evidence cannot be read.

## Slide 4: Synthetic benchmark (1:04-1:39)
- Rules frozen, then a new test split run once
- 100 of 103 faults found, 0 false positives
- Classes other tools can report: 57 of 60, baselines combined 16 of 60

**Script.** We tested on a synthetic benchmark that we wrote ourselves. The rules were frozen with a git tag before the test split was generated, and run once. UniBOM-Verify found one hundred of one hundred and three planted faults, with no false positives. The three misses are one variant we deliberately left uncovered. In the classes that existing tools can report at all, it found fifty-seven of sixty. Syft, picklescan and a crypto script combined found sixteen.

## Slide 5: Existing tools and router firmware (1:39-2:06)
- EMBA: 6 of 27 component faults, the same as Syft
- OpenWrt version drift: 81 of 81, EMBA with a diff too
- First rules found 0 of 45 injected faults; fixed rules 45 of 45

**Script.** The firmware analyser EMBA found six of twenty-seven component faults, the same as Syft. On real OpenWrt router firmware, EMBA does as well as we do at reading packages: both find all eighty-one version differences. Our first rules found none of forty-five injected faults there. After fixing that, they find all forty-five, but we tuned them on those images.

## Slide 6: Real AI images, where it failed (2:06-2:43)
- Four public images, frozen rules, run once
- vLLM: 1294 of 1304 "model missing" alarms were lines of source code
- Only 1 of 5 package updates noticed

**Script.** Then we ran the frozen rules on four public AI server images. This is where it failed. On vLLM, a third-party generator listed lines of source code as AI models, and we reported them as missing. Twelve hundred and ninety-four of the thirteen hundred and four findings pointed at lines of source code, and in our audit none of the nineteen we sampled was right. And between two versions of an image, we noticed only one of five package updates.

## Slide 7: Audit, fixes, and an unseen image (2:43-3:19)
- Audit by one author, not blinded: 0 of 19 sampled alarms right
- Fixes made afterwards: those alarms fell from 1304 to 10
- Unseen image: 6 of 6 audited findings true, all of low value

**Script.** That audit was done by hand, by one author, and not blinded. We then fixed the causes. Those alarms fell from thirteen hundred and four to ten. This was done after seeing the data, and nine of the ten left were still wrong, so we fixed those too. Then we froze the rules again and tried one image they had never seen. All six audited findings were true, but none was very useful, such as old root certificates.

## Slide 8: Demo (3:19-4:04)
- `python -m unibom verify examples/dev-0001 --advisories bench/advisories.json`
- C14: CBOM claims TLS 1.3, SBOM lists OpenSSL 1.0.2u
- With `--no-cross` the finding disappears

**Script.** One command checks an example device. It reports the contradiction between the CBOM and the SBOM. Switch off the cross-BOM checks and the finding disappears. In a pipeline, you unpack each release image, run this one command, store the report and compare it with the last release. It comes with an exit code that can stop a release, SARIF output, a Dockerfile and a GitHub workflow.

## Slide 9: Limits and use (4:04-4:47)
- Synthetic benchmark; an earlier version (v4) caught 1 of 8 evasion tricks
- Static only: encrypted or opaque content stays unverified
- Open source (MIT): for vendors, auditors, buyers

**Script.** The limits. Our benchmark is synthetic, so these are not detection rates on real devices. An earlier version of the rules, version four, caught only one of eight tricks designed to evade it; we did not repeat that test on the current version. Encrypted content stays unverified. The EU Cyber Resilience Act requires an SBOM from the eleventh of December 2027, and a required SBOM can still be wrong. Vendors, auditors and buyers can use it to ask not just whether a BOM exists, but whether it is true. It is open source.

---
## Recording notes
- The script is 590 words: about 4:32 at 130 words per minute, plus about 15 seconds for the demo. The limit is 5:00,
  so rehearse once with a timer. If you run long, record the command output beforehand.
- Do not say "detection rate on real devices". Do not call the crypto baseline an existing tool.
- "Post-hoc" results (slide 7) were obtained after seeing the data; say so.

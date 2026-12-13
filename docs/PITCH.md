# Pitch: UniBOM-Verify (video, title slide plus 9 content slides)

Official hackathon template. Spoken script at 130 words per minute, one paragraph per slide (deck: `slides/UniBOM-Verify-pitch_v3.pptx`).
The site sets only a 5-minute limit, no slide limit. Every number comes from `results/` or `paper/numbers.tex`.

---
## Slide 0: Title: UniBOM-Verify: Checking SBOM, CBOM and AI-BOM Claims Against Device Evidence (0:00-0:05, 6 s, 12 words)
**Visual.** Template cover: paper title, both authors with affiliations, SafeIoT Hackathon Track 2: BOM Verification, repo URL

**Script.** I'm Thanushree Sridhara, and with Guru Karthik Bolugudde Prabhakar I built UniBOM-Verify.

## Slide 1: Problem: a BOM is a claim, and two valid BOMs can contradict each other (0:05-0:28, 23 s, 50 words)
**Visual.** Three BOM boxes (SBOM, CBOM, AI-BOM); SBOM OpenSSL 1.0.2u against CBOM TLS 1.3 marked C14 (paper Figure 2)
- Each BOM passes its schema check
- The CBOM claims TLS 1.3, the SBOM lists OpenSSL 1.0.2
- Together they are impossible

**Script.** Connected devices come with bills of materials for software, cryptography and AI models. But a bill of materials is only a claim. Here the CBOM says TLS 1.3, while the SBOM lists OpenSSL 1.0.2, which cannot do that. Each file passes its schema check. Only reading both shows the problem.

## Slide 2: Approach: UniBOM-Verify checks every BOM against the device and against the others (0:28-0:50, 22 s, 47 words)
**Visual.** Full-width pipeline: firmware, unpack, evidence, normalise, per-BOM rules, cross-BOM checks, informational, report (paper Figure 1)
- Static only: files are read, never executed
- CONFIRMED: automated evidence. REVIEW: a person must look
- UNVERIFIABLE: cannot be checked from the device

**Script.** UniBOM-Verify reads the unpacked filesystem: packages, binaries, model files, certificates and configuration. Nothing is executed. It checks each BOM against that evidence, and the BOMs against each other. Confirmed means automated evidence. Review means a person must look. Unverifiable means it cannot be checked from the device.

## Slide 3: Protocol: rules were frozen by git tag before each test, which was then run once (0:50-1:07, 18 s, 38 words)
**Visual.** Timeline of tags v1 to v5 (9 to 10 December 2026)
- Rules developed on the development split only
- Freeze with a git tag, then generate a fresh test split
- Test run once; results reported with the misses

**Script.** We developed the rules on a development split only. Then we froze them with a git tag, generated a fresh test split and ran it once. We did this five times. Version five is the last held-out test.

## Slide 4: Results, synthetic benchmark: 100 of 103 faults found with 0 false positives (1:07-1:46, 38 s, 83 words)
**Visual.** Tiles 57 of 60 against 16 of 60, and a bar chart of faults found per tool in the comparable classes (results/v5/test/comparable_classes.json)
- 100 of 103 found, 0 false positives
- 3 misses: one variant left uncovered on purpose
- Synthetic benchmark we wrote ourselves; the same team wrote the rules

**Script.** This is a synthetic benchmark we wrote ourselves, and the same team wrote the generator and the rules, so it shows agreement with the benchmark, not how well the tool works on real devices. UniBOM-Verify found one hundred of one hundred and three planted faults, with no false positives. The three misses are one variant we left uncovered on purpose. In the classes other tools can report, it found fifty-seven of sixty. Syft, picklescan and a crypto script we wrote found sixteen combined.

## Slide 5: Results, firmware: EMBA found 6 of 27 faults, like Syft; on OpenWrt our first rules found none until tuned (1:46-2:19, 33 s, 72 words)
**Visual.** Three number tiles: EMBA 6 of 27; OpenWrt drift 81 of 81; OpenWrt injected faults 0 to 45 of 45 (tuned, not held out)
- Drift truth is the diff of two opkg status files: package reading works, drift frequency unknown
- 45 of 45 came after we fixed the rules on these images
- Held-out Ubuntu Base: 101 deb packages, 0 false alarms, 45 of 45 package faults

**Script.** The firmware analyser EMBA found six of twenty-seven component faults, the same as Syft. On OpenWrt router firmware, EMBA with a diff and our tool both find all eighty-one package differences, which shows package reading works, not how often drift happens. Our first rules found none of forty-five injected faults. After tuning on that data they find all forty-five. A held-out Ubuntu Base image gave no false alarms and forty-five of forty-five.

## Slide 6: Real AI images: the frozen rules failed (2:19-2:49, 30 s, 65 words)
**Visual.** Bar: 1294 of 1304 vLLM findings pointed at lines of source code
- vLLM: 1294 of 1304 findings pointed at source lines
- Audit: none of 19 sampled was right
- Drift: 1 of 5 package updates noticed

**Script.** Then we ran the frozen rules on four public AI server images, and they failed. On vLLM, a generator listed lines of source code as models, and we reported them missing: twelve hundred and ninety-four of thirteen hundred and four findings. In our audit, one author, not blinded, none of nineteen sampled was right. Between two image versions we noticed one of five package updates.

## Slide 7: Real AI images, post-hoc: after the audit we fixed the causes and 1304 alarms fell to 10 (2:49-3:23, 34 s, 73 words)
**Visual.** Flow Audit, Fixes, Unseen image above a bar chart of vLLM findings 1304 to 10
- Post-hoc: fixes made after seeing the data
- Alarms 1304 to 10; 9 of the 10 were still wrong, fixed in a second round
- Unseen image, Piper: 6 of 6 audited true, low value; 3 of 3 changes found

**Script.** The fixes were made after seeing the data, so they are post-hoc. They cut those alarms from thirteen hundred and four to ten. Nine of the ten were still wrong, so a second round fixed them. That is cleanup, not a held-out result. Then we froze the rules again and ran one unseen image, Piper. All six audited findings were true but of low value, and three of three injected changes were found.

## Slide 8: Demo: one command fits a SafeIoT pipeline and stops a release on a confirmed finding (3:23-3:47, 24 s, 53 words)
**Visual.** Terminal: the real command and an excerpt of its real output on examples/dev-0001
- C14: CBOM claims TLS 1.3, SBOM lists OpenSSL 1.0.2u
- Also SARIF output, a Dockerfile and a GitHub workflow
- Fits a CI step: fail the build on exit code 1

**Script.** One command checks an example device. It reports the contradiction between the CBOM and the SBOM, plus an expired certificate and a vulnerable component from our synthetic advisory list. It exits with code one, so a CI step can fail the build. There is also SARIF output, a Dockerfile and a GitHub workflow.

## Slide 9: Impact: vendors, auditors and buyers can ask whether a BOM is true, within limits (3:47-4:19, 32 s, 69 words)
**Visual.** Box with the repo URL and MIT licence
- EU CRA: manufacturers must draw up an SBOM from 11 Dec 2027; it can still be wrong
- Limits: synthetic, static only, encrypted content unverifiable
- v4 evasion test caught 1 of 8 and was not repeated

**Script.** What is the impact? Vendors, auditors and buyers. The EU Cyber Resilience Act requires manufacturers to draw up an SBOM from the eleventh of December 2027, but a required SBOM can still be wrong. The limits: the benchmark is synthetic, the analysis is static, so encrypted content stays unverifiable, and an earlier version caught only one of eight evasion cases; we did not repeat that. Open source, MIT licence.

---
## Recording notes
- Total script: 562 words, about 4:19 at 130 words per minute. A live demo of about 30 seconds fits inside the 5:00 limit.
- Say "synthetic benchmark we wrote ourselves". Do not claim performance on real devices. Do not call the crypto stand-in an existing tool.
- Slide 7 results are post-hoc: obtained after seeing the data. Say so.
- The second author is in the paper's author block (Guru Karthik Bolugudde Prabhakar).

# Design spec

## Problem
SBOMs, CBOMs and AI-BOMs are declarations. Nobody checks them against the device. Three gaps:
1. Declared software components are incomplete or wrong (SBOM generators disagree with each other).
2. AI-BOMs describe models from model-card metadata, not from the model file on the device. Digest, format,
   architecture, licence and runtime claims can all be wrong, and unsafe formats (pickle) go unnoticed.
3. The three BOMs are checked, if at all, one by one. Contradictions between them are invisible, for example a CBOM
   that claims TLS 1.3 while the SBOM lists OpenSSL 1.0.2, or an AI-BOM that names a runtime missing from the SBOM.

Contribution: **UniBOM-Verify**, a verifier that (a) extracts evidence from an unpacked device filesystem,
(b) checks each BOM against that evidence, (c) checks the BOMs against each other, and (d) labels every finding
CONFIRMED / REVIEW / UNVERIFIABLE. Plus a seeded synthetic benchmark with ground truth.

## Pipeline
collect (unpacked rootfs + three CycloneDX 1.6 JSON files) -> extract evidence -> normalise names, versions, licences
-> apply rules per BOM -> apply cross-BOM rules -> label status -> structured JSON/Markdown report.

Evidence extractors (static only): pip `dist-info`, dpkg status, version strings in ELF binaries (OpenSSL, BusyBox),
model files (GGUF via `gguf`, safetensors header, ONNX via `onnx`, pickle opcodes via `pickletools`), PEM certificates
(`cryptography`), crypto settings in `etc/*.conf`.

## Verification taxonomy (the Track 2 list plus AI-specific and cross-BOM classes)
| ID | Class | Needs | Typical status |
|---|---|---|---|
| C01 | Missing component (declared, not on device) | SBOM/AI-BOM + inventory | CONFIRMED / UNVERIFIABLE if no inventory |
| C02 | Wrong component version (or not checkable) | SBOM + evidence | CONFIRMED / REVIEW (binary string) / UNVERIFIABLE (opaque) |
| C03 | Undeclared dependency (on device, not in BOM) | SBOM/AI-BOM + inventory | CONFIRMED |
| C04 | Vulnerable component | advisory list | CONFIRMED / REVIEW (declared only) |
| C05 | Deprecated crypto primitive or protocol version | config, certs, CBOM | CONFIRMED |
| C06 | Weak key size | certs, CBOM | CONFIRMED |
| C07 | Expired or self-signed certificate | certs | CONFIRMED |
| C08 | Missing AI model metadata | AI-BOM | CONFIRMED |
| C09 | Inconsistent model/runtime dependency | AI-BOM + SBOM + device | CONFIRMED / REVIEW |
| C10 | Model claim contradicted by file (digest, size, format, architecture) | AI-BOM + file | CONFIRMED |
| C11 | Unverifiable provenance claim (file unreadable/encrypted) | AI-BOM + file | UNVERIFIABLE |
| C12 | Wrong or missing licence | SBOM/AI-BOM + metadata | CONFIRMED |
| C13 | Unsafe model format (code-executing pickle) | file | CONFIRMED |
| C14 | CBOM inconsistent with device or with SBOM | CBOM + config + certs + SBOM | CONFIRMED |
| C15 | Quantum-vulnerable public-key crypto (RSA / EC / DH) in use or declared: informational, for migration planning (v2; RSA < 2048 stays C06) | certificates + config + CBOM | REVIEW |
| C16 | Shadow AI model: model content (GGUF / safetensors magic) in a file with no model name or extension, absent from the AI-BOM | file headers + AI-BOM | CONFIRMED |
| C17 | GGUF chat template, tokenizer or file type differs from the AI-BOM claim (digest consistent) | AI-BOM + GGUF metadata | CONFIRMED |
| C18 | CBOM claims a post-quantum KEM (ML-KEM / Kyber) but the TLS config offers only classical key exchange (was C15 in v1) | CBOM + config | CONFIRMED |

*Amendment (9 Dec 2026, before `rules-frozen`):* C15-C17 added. C15 is a CBOM-vs-config consistency check, not a
general "uses quantum-vulnerable crypto" policy flag (that would fire on every classical device; stated as future
work). C16 uses header reads only (GGUF magic, safetensors header shape); ONNX/pickle are not detected by magic.
C17 checks only claims present in the AI-BOM (`unibom:chat_template_sha256`, `unibom:tokenizer`, `unibom:file_type`).
Other pre-freeze changes: cipher-string exclusions (`!MD5`) are not usage; CA certificates with legacy signature
hashes are not flagged; licence expressions are compared per alternative; a CBOM certificate missing from the device
is a C14; unknown runtimes and unparsed undeclared model-like files are REVIEW, not CONFIRMED.

*Amendment v2 (before `rules-frozen-v2`):* the v1 C15 is renamed C18 (v1 results keep the old label; v1 C15 = v2 C18).
The new C15 is an informational finding (status REVIEW), one per quantum-vulnerable public-key asset: each RSA/EC
certificate key found on the device (subject = certificate path, message gives key type and size), each config entry
whose cipher/key-exchange/group/signature value names RSA, ECDSA, ECDH(E), DH(E) (subject = `path:key`), and each
CBOM algorithm or certificate entry of that kind (`cbom:<name>`, `cbom-cert:<file>`). RSA below 2048 bits is not
repeated as C15 because C06 (CONFIRMED) covers it. Wording is "quantum-vulnerable, relevant to migration planning";
it is not a claim that RSA or EC is broken today. Each device report also carries an "RSA/PQC exposure summary"
(assets found, assets declared in the CBOM, undeclared assets, whether any PQC algorithm is declared). C15 is excluded
from the headline P/R/F1 of the fault classes and reported separately, since it fires on most clean devices.
Other v2 changes: opkg status files are read; generic components without a file-location claim are UNVERIFIABLE (not
CONFIRMED-missing); unknown pickle imports are C13 REVIEW, dangerous imports CONFIRMED; shadow-model sniffing covers
pickle and ONNX; certificates are detected by content; JSON/TOML configs under etc/ are parsed.

Cross-BOM rules (the novelty): C18 (CBOM PQC claim vs config), C09 (AI-BOM runtime vs SBOM), C14 (CBOM TLS claim vs SBOM OpenSSL version; CBOM vs
config; CBOM vs certificates).

## Synthetic benchmark (`bench/generate.py`)
- One bundle = unpacked device (`rootfs/`) + three BOMs + `truth.json`. Two styles: Debian-like (dpkg + pip) and
  vendor-like (ELF blobs with version strings + pip). Three models per device in different formats.
- Clean bundles contain **benign variations** that naive diffing flags: name case/underscores, Debian epochs and
  revisions, licence aliases, lower-case licence strings in model metadata. They also contain **opaque** components
  whose correct answer is UNVERIFIABLE.
- Fault injection per class (0 to 3 faults per bundle, 17 classes, plus clean bundles). Each injection writes the
  ground truth (class, subject, expected status).
- `dev` seeds 0..59 and `test` seeds 1000..1059. Test uses fault variants not used on dev (for example different
  weak-crypto settings, one uncovered on purpose), so frozen rules are checked on variants they were not tuned on.
- All generated BOMs must validate against the CycloneDX 1.6 JSON schema (test this).
- Limitation to state: the same author wrote generator and rules. Hence the real-artifact check below.

## Baselines (compare in the paper)
Run on a machine with internet access:
- B0 CycloneDX schema validator (`cyclonedx-python-lib`): structure only.
- B1 **Syft** on `rootfs/` to generate an SBOM, then diff against the declared SBOM (covers C01, C02, C03).
- B2 **Grype** on the Syft SBOM (covers C04; uses real vulnerability data, so report it separately from the
  synthetic advisories).
- B3 **picklescan** on model files (covers C13).
- B4 crypto stand-in: a plain script that checks certificates and greps configs (covers C05, C06, C07).
- B5 union of B1+B3+B4 ("best single-domain tools combined").
Say plainly which baselines are stand-ins. Report precision, recall, F1 per class and overall, status accuracy,
runtime. UniBOM-only classes (C08-C12, C14-C18) have no baseline: say so.

## Ablations
`--no-normalize` (shows false positives from benign variations), `--no-cross` (shows what cross-BOM rules add),
and rules-only vs rules+status labelling.

## Real-artifact check (do this, it answers "synthetic only")
1. Download 2-3 tiny real models from Hugging Face (one GGUF, one safetensors, one ONNX if available), run the
   extractors, compare digest and metadata with `sha256sum` and the library readers.
2. Take a real Debian/Python container root filesystem (for example `docker export` of `python:3.12-slim`), run the
   extractors, and compare the package inventory with Syft's. Report agreement.
Keep it small; it supports the claim that extraction works on real data, not that detection rates transfer.

## Metrics
Per class and micro-average: precision, recall, F1 against ground truth on (class, subject). Status accuracy:
share of true positives with the right status. Runtime per bundle (median, p95) and scaling with model size.
Error analysis: list every false positive and false negative on the test split and explain it.

## Limitations to state in the paper
Synthetic benchmark; same author for generator and rules; no firmware unpacking (starts from an unpacked rootfs);
no TFLite/TensorRT parsing; encrypted or opaque content is UNVERIFIABLE by design; advisory list is synthetic;
static analysis only; CycloneDX only (SPDX not covered); weak DH groups and similar are not covered.
Ethics: all inputs are synthetic or public; pickle files are never loaded; no exploitation.

## Amendment v4 (10 Dec 2026, before `rules-frozen-v4`)
Developed on dev seeds only. Existing class IDs are reused; "cross" means the check is removed or weakened by `--no-cross`.

| Class | New check | Status | `--no-cross` |
|---|---|---|---|
| C05 | `dh_params` of 512 bits or less (1024-bit groups stay uncovered on purpose) | CONFIRMED | unchanged |
| C09 | ONNX opset of the model above what the SBOM's onnxruntime supports, per the official table [1] (releases 1.0-1.20; others not checked). Subject `path:opset` | CONFIRMED | removed |
| C13 | GGUF chat template with dunder attribute access, `attr()` filter, import or execution call inside Jinja tags. Text scan; never rendered. Subject `path:chat_template` | CONFIRMED if the SBOM lists llama-cpp-python >= 0.2.30, < 0.2.72 (CVE-2024-34359 [2]); else REVIEW | REVIEW |
| C13 | ONNX external data with an absolute or `..` location, or a symlink leaving the model directory. Subject `path:external_data` | CONFIRMED if the SBOM lists onnx <= 1.15.0 (traversal, CVE-2024-27318 [3]) or < 1.21.0 (symlink, CVE-2026-34447 [4]); else REVIEW | REVIEW |
| C14 | Certificate file that cannot be parsed (not PEM, or an algorithm the library lacks, such as SLH-DSA). Subject `unparsed-cert:path` | UNVERIFIABLE | unchanged |
| C18 | CBOM claim of ML-KEM, ML-DSA or SLH-DSA, or a config value naming ML-DSA or SLH-DSA, against the SBOM's OpenSSL [5]. Subject `cross:pqc-openssl` | CONFIRMED if OpenSSL < 3.5 and no liboqs / oqs-provider; REVIEW if >= 3.5 (capability, not proof of use) | removed |

Fixes: SBOM entries of ecosystems without a reader (npm, Go, Maven, ...) are UNVERIFIABLE, not missing; CBOM certificates
are located by `evidence.occurrences` as well as `unibom:file`; a path that is not a bundle exits with code 2.

Limits: the template and external-data checks are static pattern checks, so obfuscated payloads can evade them.

[1] https://onnxruntime.ai/docs/reference/compatibility.html
[2] https://github.com/advisories/GHSA-56xg-wfcc-g829
[3] https://nvd.nist.gov/vuln/detail/CVE-2024-27318
[4] https://nvd.nist.gov/vuln/detail/CVE-2026-34447
[5] https://github.com/openssl/openssl/blob/openssl-3.5/NEWS.md
(all read 10 Dec 2026)

Changes from the false-positive review before the freeze (found by code reading and synthetic probes, not on the real images):
SBOM operating-system entries, declared model files that exist but are not recognised, and certificates declared in a file
none can be read from are UNVERIFIABLE; a package installed twice matches either version; single-file `*.egg-info` is
read; dpkg entries not in state `installed` are ignored; empty config values and `-NAME` cipher exclusions are not usage;
absolute paths in a BOM are paths on the device; support files (`.json`, `.md`, `.py`, ...) in a `models/` folder count only
if their content is a model; an unnamed pickle (C16), an expired CA certificate (C07) and a licence mismatch against vague
metadata such as "BSD" (C12) are REVIEW. Left as they are: certificates in test folders of installed packages, and
deprecated algorithms that a CBOM lists, are reported.

## Amendment v5 (written after the v4 test and evasion results had been seen; developed on the dev split only)

No rule was derived from an evasion case, and none of the new rules covers one.

| Class | New check | Status | `--no-cross` |
|---|---|---|---|
| C09 | AI-BOM runtime is onnxruntime and the model's `ai.onnx` opset is below 7, the lowest ONNX Runtime documents support for ([compatibility page](https://onnxruntime.ai/docs/reference/compatibility.html)) | REVIEW | unchanged |
| C13 | GGUF chat template contains characters that do not show on screen (Unicode categories Cf and Cc, except tab and line breaks) | REVIEW (a dangerous construct in the same template keeps its stronger status) | unchanged |
| C13 | ONNX external-data file inside the model directory has more than one hard link; cites CVE-2026-34446 if the SBOM's onnx is older than 1.21.0 | REVIEW | still REVIEW, no CVE cited |
| C13 | ONNX nodes use an operator domain other than `ai.onnx` / `ai.onnx.ml` that the model does not define itself | REVIEW | unchanged |

Version notes added to external-data findings:

- CVE-2026-27489 (symlink traversal): NVD gives "before 1.21.0", the GitHub advisory GHSA-3r9x-f23j-gc73 gives "before 1.20.0"; the narrower range is used.
- CVE-2026-34445 (attribute injection through `ExternalDataInfo`, onnx before 1.21.0) is not a path traversal. It is mentioned in the finding text, never changes a status, and the `external_data` keys themselves are not inspected.

Test split: stratified (`bench.generate --stratified`). Every stratum in `STRATA` appears at least 3 times, 15 of 60 bundles are clean. One variant is deliberately uncovered: a 1024-bit DH group (`C06/dh1024`, test split only).

### Two false-positive fixes made before the v5 freeze

Both were found on synthetic and probe data, before any real image was evaluated.

1. **ONNX weights stored as `*.bin`** were parsed as a pickle and reported as an undeclared model (C03 CONFIRMED). Seen in a synthetic dev case. Now a `.bin` file that an ONNX model references as external data is treated as part of that model, **only if** it contains no pickle opcode that imports anything. A referenced `.bin` that does is still reported (C03, and C13 if the import is dangerous).
2. **Runtimes that are not packages.** "AI-BOM runtime is not listed in the SBOM" (C09) is now REVIEW instead of CONFIRMED for `llama.cpp` and `ollama`. This one was **anticipated from tool behaviour**, not observed as an error: probing cdxgen on synthetic model files showed that it declares the runtime `llama.cpp`, and a package-based SBOM tool is not expected to list a compiled binary.

## Real-artifact plan (declared before any real image was evaluated)

`scripts/real_images.py`, run once after the v5 freeze. A case study of a few images: it shows how extraction behaves and what false positives occur, not how common problems are.

1. llama.cpp server image with a small GGUF model; Microsoft's ONNX Runtime server v1.0.0 (old and no longer maintained) with a small ONNX model.
2. Ollama image with `smollm2:135m`, downloaded as manifest and blobs; nothing is run.
3. vLLM CPU image with a small safetensors model; filesystem export only. Dropped and listed as untested if not unpacked by Saturday 12 December 2026, 10:00 Berlin.
4. Drift pair: SBOM of ONNX Runtime server v0.5.1 against the filesystem of v1.0.0 (ground truth from package metadata, so it tests plumbing). Mutation tests on the real BOMs are semi-synthetic.

About 30 findings, stratified over images and classes, are audited by one author (not blinded). No recall or real-world precision is claimed. Every finding is reported as found, including detection gaps; rules are not changed, and any later fix is labelled post-hoc.

5. Added later on 2026-12-10, still before any real artifact was evaluated: two real scikit-learn model files (one `.pkl`, one `.joblib`) from Hugging Face, checked with `scripts/real_classic_ml.py`. Selection rule in that script. The frozen rules and `real_images.py` are unchanged.

## Firmware-analyser comparison: EMBA (declared before EMBA was run)

Added on 2026-12-10, after the v5 test split and the real images had been run. UniBOM-Verify is not changed.

EMBA (release v2.0.5, container `embeddedanalyzer/emba:2.0.5a`) analyses firmware; it does not read a declared BOM. So the comparison gives it the same treatment as Syft in baseline B1: EMBA's CycloneDX SBOM of the root filesystem is diffed against the declared SBOM with the same code (`bench/baselines.py`), which can emit C01, C02 and C03. Its other findings are not mapped to our classes and are not scored.

- Static analysis only: the package, binary and kernel modules of EMBA's SBOM profile. The two emulation modules in that profile (S115, S116) are removed, so nothing from a firmware image is executed. The container has no network and no privileges, and the firmware is mounted read-only.
- Inputs: the 60 synthetic v5 test bundles, and the three OpenWrt root filesystems with the 23.05.0 to 23.05.5 drift pair (ground truth from the `opkg` status files).
- Each input is run once. A run that fails or times out is reported as failed.
- FACT is not part of this comparison unless it can be installed in an isolated environment.
- Setup changes found while testing on one dev bundle: EMBA's outer wrapper is replaced by a direct container
  start (so the input is copied into the log folder as the wrapper does), and an empty placeholder stands in for
  its CVE database, which the SBOM modules do not use.

## Post-hoc fixes for false positives found in the real-image audit

Written on 10 December 2026, after the v5 real-image run and its audit. These changes were made **because of** those
results. The v5 results stay as reported; results with the fixes go to `results/v6-posthoc/` and are not held out.

| Observed false positive | Change | What the change can now miss |
|---|---|---|
| C01 for AI-BOM entries that only point to a line of source code (`file#Lnn`) | not treated as claims about a model file; counted in a report note | a real missing model declared that way |
| C03 for text files (Tcl `.enc` tables; JSON, template and licence blobs in Ollama's store) | a file with unrecognised format whose content is plain text is not a model | a model stored as text, for example base64 |
| C16 for Python's grammar cache | a pickle in an unnamed file counts only if it imports something | an unnamed pickle of plain lists and numbers |
| C09 "no runtime found" although `libonnxruntime.so` is present | that library counts as the ONNX runtime | a runtime library that is present but broken or unused |
| C12 for "BSD License" against a declared BSD-2-Clause | an unnumbered "BSD" on the device agrees with any BSD-n-Clause declaration | a wrong BSD variant when the device does not say which |

Check: the synthetic dev and v5 test splits are run again as a regression check, and the four images are run again with a
new audit sample. Because the fixes were derived from these images, the new audit shows whether they work there, not how
they generalise.

## Second round of post-hoc fixes, then one unseen image

Written on 10 December 2026, after the audit sample of the re-run showed two more kinds of false positive.

| Observed false positive | Change | What the change can now miss |
|---|---|---|
| C01 for loose program files (`.exe`) that Syft lists without a package URL, although the file is at the listed location | an entry without package URL whose listed file is on the device is UNVERIFIABLE, not missing | a wrong version of such a file (it could not be checked before either) |
| C12 for "Apache Software License" against a declared Apache-2.0 | an unnumbered "Apache Software License" agrees with Apache-n.n | a wrong Apache version when the device does not say which |
| C12 for a copyright line in the licence field | a licence field that starts with "Copyright" is not a licence name; the classifier is used | a licence stated only in that text |

**Unseen image (chosen before it was downloaded or run):** the `rhasspy/wyoming-piper` container image (Piper
text-to-speech, used in smart-home voice assistants) with the `en_US-lessac-medium` voice from
`rhasspy/piper-voices`. BOMs are generated the same way as for the other images. The rules are tagged
`rules-frozen-v7` first, the image is run once, and it is reported as it comes out. A sample of its findings is
audited with the same rubric. It is one image, so it is a case study, not a rate.

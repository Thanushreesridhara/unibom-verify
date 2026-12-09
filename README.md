# UniBOM-Verify

UniBOM-Verify checks whether an edge-AI device's declared SBOM, CBOM and AI-BOM (CycloneDX 1.6) are complete and
correct. It extracts static evidence from an unpacked device filesystem (packages, ELF version strings, model files,
certificates, configuration), compares each BOM with that evidence, and compares the three BOMs with each other.
Every finding is labelled `CONFIRMED` (deterministic evidence), `REVIEW` (heuristic or partial) or `UNVERIFIABLE`
(evidence not accessible). Entry for the SafeIoT hackathon, Track 2 (BOM Verification). MIT licence.

> **Scope warning.** The benchmark is **synthetic** (devices, package versions and `SYN-` advisories are generated), and the same
> author wrote the generator and the rules. Results show consistency with the benchmark's ground truth, not detection
> rates on real devices. The tool starts from an *unpacked* root filesystem and is static-analysis only.

## Install
```bash
python -m venv .venv && . .venv/bin/activate        # or: uv venv .venv
pip install -r requirements.txt                       # pinned; tested on Python 3.12, CI runs 3.10-3.12
```
Baselines need [Syft](https://github.com/anchore/syft) and [Grype](https://github.com/anchore/grype) on your PATH
(results here used Syft 1.57.2 and Grype 0.122.1; run `grype db update` once). Without them, B1/B2 are skipped with install hints.

## Quick start
```bash
python -m unibom verify examples/dev-0001 --advisories bench/advisories.json --ref-date 2026-12-09          # Markdown report
python -m unibom verify examples/dev-0001 --advisories bench/advisories.json --ref-date 2026-12-09 --format json
```
A bundle is `<bundle>/rootfs/` (unpacked device) plus `<bundle>/bom/{sbom,cbom,aibom}.cdx.json`. Exit code 1 means at
least one `CONFIRMED` finding (usable as a CI gate), 0 means none. `examples/` holds one generated bundle with its three BOMs
and a sample report (`dev-0001-report.md` / `.json`): the CBOM claims TLS 1.3 while the SBOM lists OpenSSL 1.0.2u, a cross-BOM
contradiction (C14) that neither BOM shows on its own.

## Reproduce the results (one command each)
```bash
python -m bench.generate --out bench/data --dev 60 --test 60     # seeded synthetic benchmark (dev 0-59, test 1000-1059)
python -m pytest -q                                              # per-class tests, clean bundles, CycloneDX 1.6 validation
python -m bench.evaluate --split dev --out results/dev           # dev split (rule development)
git tag                                                          # rules-frozen marks the frozen rules
python -m bench.evaluate --split test --out results_repro        # test split: UniBOM, ablations, baselines B0-B5
python paper/gen_tables.py                                       # paper tables from results/*.json
python scripts/real_check.py                                     # real models + python:3.12-slim rootfs vs Syft (needs network, Docker)
```
`results/summary.md`, `results/error_analysis.md` and `results/*_test.json` are the committed outputs of the one official test run.
`bench.evaluate --split test` refuses to run unless the tag `rules-frozen` is an ancestor of HEAD and `unibom/` and
`bench/generate.py` are unchanged since the tag; it also refuses to overwrite an existing test result in the same output
directory (the run-once rule). Re-running into a fresh directory is a reproduction, not a new experiment.
Headline (committed results, synthetic test split, 60 bundles, 100 ground-truth findings): UniBOM-Verify 99 TP, 0 FP, 1 FN
(the miss is a generator inconsistency, see `results/error_analysis.md`); union of single-domain baselines 24 TP.

## v2 (rules frozen at tag `rules-frozen-v2`)
v1 was frozen first and then stress-tested on real OpenWrt firmware and on hand-built evasion cases; the failures
(no opkg reader; generic components without a path reported as missing; unnamed pickle/ONNX models not found) were
fixed in v2, which has its own tag and a fresh test split (seeds 2000-2059, generated after the freeze, run once).
Everything below is in `results/` and every number comes from `python -m bench.evaluate`, `scripts/real_firmware.py`
and `python -m bench.adversarial`. The benchmark is synthetic and written by the same author as the rules, so the
perfect scores below show that the rules agree with the generator, not that they would score 1.0 on real devices.

- Synthetic v2 test split (60 bundles, 94 ground-truth fault findings): UniBOM-Verify 94 TP, 0 FP, 0 FN; union of
  baselines B0-B5 27 TP (`results/v2/test/summary_test.md`). Informational C15 findings are reported separately
  (376 TP, 0 FP, 0 FN).
- Real OpenWrt firmware (3 public images, unpacked with `unibom/unpack.py`; small sample, not a detection rate): on a
  mutated real SBOM v1 found 0 of 45 injected faults and 0 of 81 version-drift differences, v2 finds 45 of 45 and 81 of 81
  with 0 false positives (`results/real_firmware_v1.md`, `results/real_firmware_v2.md`).
- Adversarial BOMs (`results/adversarial_v2.md`): 5 of 7 evasion cases detected (v1: 0 of 7). The two misses, a
  provenance lie with a matching digest and a package hidden from both the package database and the SBOM, cannot be
  detected by static offline checks and are documented as limits.
- `--emit-vex FILE` writes the C04 findings as a CycloneDX 1.6 VEX document (state `in_triage`: presence only, no
  reachability claim). `docs/CONTROL_MAPPING.md` maps finding classes to published guidance; it is not a compliance claim.
- C15 (v2) is an informational finding for quantum-vulnerable public-key crypto (RSA, EC, DH) in certificates,
  configuration and the CBOM, with an "RSA/PQC exposure summary" per device. It is migration-planning information and
  does not claim that these algorithms are broken today. The v1 class C15 (CBOM post-quantum claim vs TLS config) is C18 in v2.

```
unibom/    verifier: model.py (findings, classes), extract.py (evidence), bomio.py (CycloneDX readers),
           normalize.py, verify.py (all rules), __main__.py (CLI)
bench/     generate.py (synthetic benchmark + ground truth), baselines.py (B0-B5), evaluate.py, advisories.json (synthetic)
tests/     test_rules.py (per class, clean bundles, schema), test_fixes.py (rule unit tests), smoke_check.py
scripts/   real_check.py        paper/  paper.tex + tables generated from results/
results/   committed outputs    examples/  sample bundle and report        docs/  SPEC.md, paper outline, pitch script
```

## Taxonomy (17 classes, see `docs/SPEC.md`)
C01 missing component, C02 wrong version, C03 undeclared dependency/model, C04 vulnerable component (advisory list),
C05 deprecated crypto, C06 weak key, C07 expired/self-signed certificate, C08 missing AI-BOM metadata, C09 model/runtime
inconsistency (cross-BOM), C10 model claim vs file, C11 unverifiable provenance, C12 licence, C13 code-executing pickle,
C14 CBOM inconsistent with device/SBOM (cross-BOM), C15 quantum-vulnerable public-key crypto (informational), C18 CBOM post-quantum claim vs TLS config (cross-BOM),
C16 shadow AI model, C17 GGUF template/tokenizer/file-type claim.

## Baselines
B0 CycloneDX schema validation; B1 Syft + diff (C01-C03, normalised and raw variants); B2 Grype on the Syft SBOM (C04,
**real** vulnerability data, not comparable with the synthetic advisories); B3 picklescan (C13); B4 **crypto stand-in**
(a plain script written for this benchmark, not an existing tool); B5 union of B1, B3, B4. Classes C08-C12 and C14-C17 have
no baseline. Configuration is in `bench/baselines.py`; run with `python -m bench.evaluate --split dev --tools b1_normalized b3 b4 b5`.

## How to add things
**A device.** A device is a bundle directory. Put the unpacked filesystem in `rootfs/` and the three CycloneDX files in
`bom/`; run `python -m unibom verify <dir>`. For benchmark devices, extend `build_clean` / `materialize` / `build_declared`
in `bench/generate.py` (a new device style is a new branch next to `debian` / `vendor`).

**A BOM format.** BOM readers live in `unibom/bomio.py` (`declared_software`, `declared_models`, `declared_crypto`). To add a
format (for example SPDX), write a loader that returns the same `DSoft` / `DModel` / `DCrypto` records; the rules do not change.

**A rule (worked example).** Suppose we want to flag SBOM components that declare no version.
1. Add the class in `unibom/model.py`: `"C18": "SBOM component without a version"`.
2. Add the rule in `unibom/verify.py`, in the software section, inside the loop over `ds`:
   ```python
   if not d.version:
       F.append(Finding("C18", f"{d.eco or 'any'}:{nn(d.name)}", CONFIRMED, "SBOM component has no version"))
   ```
3. Add a test in `tests/test_fixes.py` that builds a minimal bundle with a version-less component and asserts
   `("C18", "pypi:foo")` is in the findings (see the helpers `bundle` and `found` there).
4. For the benchmark, add `f_C18` to `bench/generate.py` (inject the fault, call `ctx.add_truth`), and include it in `FAULTS`.
This C18 is only an illustration and is **not** part of the tool. Changing rules after the `rules-frozen` tag invalidates the
frozen test protocol; tag a new freeze and start a new test split if you do.

## Limitations
Synthetic benchmark written by the same author as the rules; no firmware unpacking; static analysis only; CycloneDX only (no
SPDX); no TFLite or TensorRT parsing; encrypted or opaque content is `UNVERIFIABLE` by design; the advisory list is
synthetic; weak DH groups and similar are not covered; real firmware images, adversarial BOM authors and documentation as an
evidence source were not evaluated. Pickle files are analysed with opcode scanning only and are never loaded.
The real-artifact check (`results/real_check.md`) shows extraction works on real files, not detection rates.

## Licence and citation
MIT, see `LICENSE`. Citation metadata: `CITATION.cff`.

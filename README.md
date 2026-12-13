# UniBOM-Verify

UniBOM-Verify checks whether an edge-AI device's declared SBOM, CBOM and AI-BOM (CycloneDX 1.6) are complete and
correct. It extracts static evidence from an unpacked device filesystem (packages, ELF version strings, model files,
certificates, configuration), compares each BOM with that evidence, and compares the three BOMs with each other.
Every finding is labelled `CONFIRMED` (deterministic evidence), `REVIEW` (heuristic or partial) or `UNVERIFIABLE`
(evidence not accessible). Entry for the SafeIoT hackathon, Track 2 (BOM Verification). MIT licence.

> **Scope warning.** The benchmark is **synthetic** (devices, package versions and `SYN-` advisories are generated), and the same
> author wrote the generator and the rules. Results show consistency with the benchmark's ground truth, not detection
> rates on real devices. The tool starts from an *unpacked* root filesystem and is static-analysis only.

## How it works
```mermaid
flowchart LR
    RF["Device files<br/>(unpacked firmware)"] --> EV["Collect evidence<br/>packages, models,<br/>certificates, config"]
    BOMS["SBOM, CBOM, AI-BOM<br/>(CycloneDX 1.6)"] --> CL["Read claims"]
    EV --> CMP["Compare claims with evidence<br/>and the BOMs with each other"]
    CL --> CMP
    CMP --> REP["Report<br/>CONFIRMED / REVIEW / UNVERIFIABLE"]
```
More diagrams (code modules, the steps of one run, cross-BOM checks, pipeline use, evaluation):
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Results (current rules: v5)
**Synthetic** test split, 60 generated bundles, rules frozen before the split was generated, run once
(`results/v5/test/`):

| | Found | False positives | Missed |
|---|---|---|---|
| UniBOM-Verify | 100 of 103 | 0 | 3 (1024-bit DH groups, left uncovered on purpose) |
| Union of Syft+diff, picklescan and a crypto stand-in | 16 of 103 | 0 | 87 |

On the classes those baselines can report at all: 57 of 60 against 16 of 60. EMBA's SBOM, diffed like Syft's, finds 6 of
the 27 component faults (C01-C03), the same number as Syft (`results/emba/`). These figures show agreement with a benchmark
written by the author of the rules, not detection rates on real devices.

**Real files** (case studies, not rates):
- Four public AI container images, v5 rules run once (`results/v5/real_images_summary.md`): many false positives, mostly
  1294 of 1304 "declared model missing" findings on vLLM, which came from AI-BOM entries that point to a line of source
  code. Only 1 of 5 package changes between two image versions was noticed (Ubuntu revision suffixes are ignored).
- After fixes derived from those images (**post-hoc**), and on one image not seen before (Piper): `results/v6-posthoc/`,
  `results/v7-posthoc/`.
- OpenWrt firmware (rules v2, tuned on these images): 81 of 81 version differences, 45 of 45 injected faults
  (`results/real_firmware_v2.md`). EMBA with a diff also finds the 81 of 81.
- An earlier version of the rules (v4) was tried on 8 evasion cases and caught 1 (`results/v4/evasion.md`). This was not
  repeated for v5.

## Result folders, versions and tags
| Folder | What it is |
|---|---|
| `results/v5/` | **Current held-out results**: synthetic test split (seeds 4000-4059), real container images, manual audit |
| `results/v6-posthoc/` | **Post-hoc**: after a first round of false-positive fixes made *because of* the v5 real-image audit |
| `results/v7-posthoc/` | **Post-hoc**: after a second round, plus one unseen image run once with these rules |
| `results/emba/` | Comparison with the firmware analyser EMBA |
| older files and folders | Earlier rule versions, kept as history (see `results/README.md`) |

**Post-hoc** means the rules were changed after seeing the results they are meant to improve, so those numbers are not a
held-out evaluation. The v5 results stay as they came out. The code in `unibom/` on `main` includes the post-hoc fixes.

| Git tag | Marks |
|---|---|
| `rules-frozen` | v1 rules, before the first test split |
| `rules-frozen-v2` | v2, after failures on real firmware |
| `rules-frozen-v3` | no rule change; frozen again before the held-out Ubuntu image |
| `rules-frozen-v4` | v4, before its test split |
| `rules-frozen-v5` | **v5, the held-out results above** |
| `posthoc-v6` | code that produced `results/v6-posthoc/` |
| `rules-frozen-v7` | second round of fixes, frozen before the unseen image |
| `posthoc-v7` | code and script that produced the unseen-image run in `results/v7-posthoc/` |

## Reproduce the results
The reproduction was run with the update checks of Syft and Grype disabled, so that no step depends on the network or
changes the vulnerability database. To disable them, set these in the same shell before the commands below:
```bash
export SYFT_CHECK_FOR_APP_UPDATE=false GRYPE_CHECK_FOR_APP_UPDATE=false
export GRYPE_DB_AUTO_UPDATE=false GRYPE_DB_VALIDATE_AGE=false
```

The v5 results belong to the v5 code, so check out that tag first:
```bash
git checkout rules-frozen-v5
python -m bench.generate --out bench/data_v5 --stratified --dev 60 --test 60 --test-start 4000   # synthetic benchmark
python -m bench.evaluate --split test --data bench/data_v5 --out results_repro --tag rules-frozen-v5
git checkout main
```
On `main`:
```bash
python -m pytest -q                  # unit tests
python paper/gen_tables.py           # paper tables and numbers from results/
cd paper && latexmk -pdf paper.tex   # the paper
```
`bench.evaluate --split test` refuses to run if `unibom/` or `bench/generate.py` differ from the given tag, and refuses to
overwrite an existing test result (the run-once rule). Running into a fresh directory is a reproduction, not a new result.

## Install
```bash
python -m venv .venv && . .venv/bin/activate        # or: uv venv .venv
pip install -r requirements.txt                       # pinned; tested on Python 3.12, CI runs 3.10-3.12
```
Prerequisites beyond Python: a TeX distribution with `latexmk` and the `acmart` class (only to build the paper), and Docker
(only for the EMBA and CBOMkit-theia baselines, which run in containers with no network).

Baselines need [Syft](https://github.com/anchore/syft) and [Grype](https://github.com/anchore/grype) on your PATH
(results here used Syft 1.57.2 and Grype 0.122.1; run `grype db update` once). Without them, B1/B2 are skipped with install hints.

### Pinned baseline versions and configuration
| Baseline | Version | Invocation / configuration |
|---|---|---|
| B1 Syft + diff | Syft 1.57.2 | `syft dir:<rootfs> -o cyclonedx-json -q`; the diff reads only `pypi` and `deb` components against the SBOM (`bench/baselines.py`, `b1_syft_diff`); normalised and raw variants |
| B2 Grype | Grype 0.122.1 | `grype sbom:<syft sbom> -o json -q`; real vulnerability data. The v5 run used a database built 2026-12-10, so Grype counts can differ on re-runs |
| B3 picklescan | 1.0.5 (`requirements.txt`) | `scan_file_path` on files with extension `.pt .pth .pkl .ckpt .bin` |
| B4 crypto stand-in | this repo | plain script, not an existing tool |
| B0 schema | `cyclonedx-python-lib` (pinned in `requirements.txt`) | strict JSON validation against CycloneDX 1.6 |
| extra: ModelScan | 0.8.8 (`pip install modelscan`) | `modelscan scan -p <file copy named .pkl> -r json` (its PyTorch scanner skips raw pickle streams under `.pt`/`.bin` names) |
| extra: sbomqs | v2.1.4 (release binary) | `sbomqs score --json <sbom>` |
| extra: CBOMkit-theia | 1.3.0 (Docker) | `scripts/theia_baseline.py` |
| extra: EMBA | 2.0.5 (Docker) | static SBOM modules only, `scripts/emba_compare.py` |

`python scripts/extra_baselines.py` runs the two extra baselines (needs `modelscan` and `sbomqs` on PATH).

## Quick start
```bash
python -m unibom verify examples/dev-0001 --advisories bench/advisories.json --ref-date 2026-12-09          # Markdown report
python -m unibom verify examples/dev-0001 --advisories bench/advisories.json --ref-date 2026-12-09 --format json
```
A bundle is `<bundle>/rootfs/` (unpacked device) plus `<bundle>/bom/{sbom,cbom,aibom}.cdx.json`. Exit code 1 means at
least one `CONFIRMED` finding (usable as a CI gate), 0 means none. `examples/` holds one generated bundle with its three BOMs
and a sample report (`dev-0001-report.md` / `.json`): the CBOM claims TLS 1.3 while the SBOM lists OpenSSL 1.0.2u, a cross-BOM
contradiction (C14) that neither BOM shows on its own.

## Repository layout
```
unibom/    verifier: model.py (findings, classes), extract.py (evidence), bomio.py (CycloneDX readers),
           normalize.py, verify.py (all rules), unpack.py, sarif.py, vex.py, __main__.py (CLI)
bench/     generate.py (synthetic benchmark + ground truth), baselines.py (B0-B5), evaluate.py, advisories.json (synthetic)
tests/     unit tests per rule, clean bundles, CycloneDX 1.6 and SARIF schema checks
scripts/   real-image runs, EMBA and other comparisons, audit reports
paper/     paper.tex, references.bib, tables generated from results/
results/   committed outputs      examples/  sample bundle and report      docs/  architecture, spec, pipeline use
```

## Taxonomy: 18 classes (see `docs/SPEC.md`)
17 fault classes and one informational class (C15). C01 missing component, C02 wrong version, C03 undeclared
dependency/model, C04 vulnerable component (advisory list), C05 deprecated crypto, C06 weak key, C07 expired/self-signed
certificate, C08 missing AI-BOM metadata, C09 model/runtime inconsistency, C10 model claim vs file, C11 unverifiable
provenance, C12 licence, C13 unsafe model content, C14 CBOM inconsistent with device or SBOM, C15 quantum-vulnerable
public-key crypto (informational, for migration planning), C16 shadow AI model, C17 GGUF template/tokenizer/file-type claim,
C18 CBOM post-quantum claim contradicted. Some checks in C09, C13, C14 and C18 read two BOMs (cross-BOM).

## Baselines
B0 CycloneDX schema validation; B1 Syft + diff (C01-C03, normalised and raw variants); B2 Grype on the Syft SBOM (C04,
**real** vulnerability data, not comparable with the synthetic advisories); B3 picklescan (C13); B4 **crypto stand-in**
(a plain script written for this benchmark, not an existing tool); B5 union of B1, B3, B4. Classes C08-C12, C14 and C16-C18 have
no baseline. Configuration is in `bench/baselines.py`; run with `python -m bench.evaluate --split dev --tools b1_normalized b3 b4 b5`.

## How to add things
**A device.** A device is a bundle directory. Put the unpacked filesystem in `rootfs/` and the three CycloneDX files in
`bom/`; run `python -m unibom verify <dir>`. For benchmark devices, extend `build_clean` / `materialize` / `build_declared`
in `bench/generate.py` (a new device style is a new branch next to `debian` / `vendor`).

**A BOM format.** BOM readers live in `unibom/bomio.py` (`declared_software`, `declared_models`, `declared_crypto`). To add a
format (for example SPDX), write a loader that returns the same `DSoft` / `DModel` / `DCrypto` records; the rules do not change.

**A rule (worked example).** Suppose we want to flag SBOM components that declare no version.
1. Add the class in `unibom/model.py`: `"C99": "SBOM component without a version"` (C99 is an illustrative id; C01-C18 are taken).
2. Add the rule in `unibom/verify.py`, in the software section, inside the loop over `ds`:
   ```python
   if not d.version:
       F.append(Finding("C99", f"{d.eco or 'any'}:{nn(d.name)}", CONFIRMED, "SBOM component has no version"))
   ```
3. Add a test in `tests/test_fixes.py` that builds a minimal bundle with a version-less component and asserts
   `("C99", "pypi:foo")` is in the findings (see the helpers `bundle` and `found` there).
4. For the benchmark, add `f_C99` to `bench/generate.py` (inject the fault, call `ctx.add_truth`), and include it in `FAULTS`.
This C99 is only an illustration and is **not** part of the tool. Changing rules after a freeze tag (`rules-frozen*`) invalidates the
frozen test protocol; tag a new freeze and start a new test split if you do.

## Use in CI
`unibom verify` exits 1 when a `CONFIRMED` finding exists. A minimal GitHub Actions job (also in `examples/ci/unibom-verify.yml`):
```yaml
name: verify-boms
on: [push, pull_request]
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: {python-version: "3.12"}
      - run: pip install -r requirements.txt
      - run: python -m unibom verify path/to/bundle --format json > unibom-report.json   # non-zero exit fails the job on CONFIRMED findings
      - if: always()
        uses: actions/upload-artifact@v4
        with: {name: unibom-report, path: unibom-report.json}
```
Example inputs for such a job are in `examples/dev-0001/bom/` (`sbom.cdx.json`, `cbom.cdx.json`, `aibom.cdx.json`, synthetic).

## Limitations
The benchmark is synthetic and written by the author of the rules. Static analysis only; CycloneDX only (no SPDX); no
TFLite or TensorRT parsing; `.joblib` models and BOM signatures are not checked. Encrypted firmware cannot be unpacked
(the unpack step handles gzip, SquashFS and tar), and opaque content, such as a stripped binary without a version string, is
`UNVERIFIABLE`. Ubuntu package revision updates are treated as the same version. Pattern checks can be evaded. The
advisory list is synthetic. Real-file results are a handful of images with one unblinded auditor. Pickle files are scanned
for opcodes and never loaded.

## Licence and citation
MIT, see `LICENSE`. Citation metadata: `CITATION.cff`.

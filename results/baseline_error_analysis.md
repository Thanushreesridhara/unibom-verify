# Why Syft + diff (B1) finds only 1/21 C02 and 1/4 C01 faults (test split, synthetic)

Method: read `results/v2/test/b1_normalized_test.json` (lists of TP/FN per bundle), the diff code in `bench/baselines.py`
(`b1_syft_diff`, `_inventory`) and the benchmark bundles; spot-check on `test-2000` with `syft dir:... -o syft-table`
(Syft 1.57.2). Syft's output was not post-processed beyond what `b1_syft_diff` does.

## Invocation and diff logic are working as designed
- Syft runs on `rootfs/` and returns components; the diff compares them with the SBOM entries of ecosystems `pypi` and `deb`.
- Evidence the pipeline works: B1 gets 4/5 C03 (undeclared `pypi:` packages) and the hits `C01 pypi:flask`,
  `C02 deb:busybox`, and the raw (un-normalised) variant produces 231 name/version-format false positives. Syft sees the
  same pypi/deb packages UniBOM sees.
- Conclusion: not a mis-configuration, so no baseline was changed and nothing was re-run.

## Where the misses come from (fault placement and baseline scope)
| Missed | Count | Cause |
|---|---|---|
| `C02 generic:vendor-fw-blob` (status UNVERIFIABLE in the ground truth) | 20 of 21 C02 | The faulty component is a declared generic component (`opt/vendor/blob.bin`, opaque, version not checkable). Syft detects no package for it (`test-2000` table: busybox, gesture-net, llama-cpp-python, numpy, onnxruntime, ... no vendor blob), and `b1_syft_diff` only diffs `pypi`/`deb`. A diff cannot say "version not checkable"; the ground truth for these is an UNVERIFIABLE finding, which only a tool that models evidence availability can emit. |
| `C01` for declared models (`opt/models/*.onnx`, `*.pt`) | 3 of 4 C01 | Declared in the AI-BOM, not the SBOM. B1 reads only the SBOM, and `_inventory` drops Syft's `model` type. |
| `C03 opt/models/anomaly-net.onnx` | 1 of 5 C03 | Undeclared model file: same filter. |

What B1 can reach in this benchmark, it gets: `C02 deb:busybox` 1/1 and `C01 pypi:flask` 1/1 (the non-model, non-generic faults), C03 4/4 on pypi packages.

## Implications for the paper
1. The 1/21 figure is dominated by 20 UNVERIFIABLE generic-component findings that a package diff is not designed to emit.
   Reading "Syft finds 1/21 C02" as "Syft misses wrong versions" would be wrong. The paper should say so and, where it
   reports comparable-class recall, state that C02's 21 findings are 20 opaque-component UNVERIFIABLE cases plus 1 wrong
   `deb` version.
2. Declared models and model files are outside a Syft+diff by design. This is a coverage gap of the baseline, and it is
   also why B5 = 27/51 and not higher.
3. A fairer, tool-agnostic comparison on the ground truth restricted to what a package diff can see
   (C01/C02/C03 on `pypi`/`deb` entries) would be B1 6/6; this is a restriction chosen after seeing the result, so it is
   reported here as explanation, not as a headline number.
4. Not done: a variant of B1 that diffs Syft `binary` and `model` types against generic and AI-BOM entries. That would be
   a new baseline designed after seeing the failures; if wanted, it must be labelled as such and run on dev first.

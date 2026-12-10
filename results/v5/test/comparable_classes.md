# Recall on comparable classes (C01, C02, C03, C05, C06, C07, C13; n = 60 ground-truth findings, synthetic test split)

| Tool | TP | FN | FP | Recall |
|---|---|---|---|---|
| unibom | 57 | 3 | 0 | 0.950 |
| b1_normalized | 6 | 54 | 0 | 0.100 |
| b1_raw | 6 | 54 | 231 | 0.100 |
| b3 | 3 | 57 | 0 | 0.050 |
| b4 | 7 | 53 | 0 | 0.117 |
| b5 | 16 | 44 | 0 | 0.267 |

## Definition
Comparable classes = classes that at least one baseline can emit by design, taken from the `COVERED` table in `bench/baselines.py`: B1 Syft+diff C01-C03, B3 picklescan C13, B4 crypto stand-in C05-C07 (B5 is their union). Ground-truth findings per class: C01 3, C02 21, C03 3, C05 6, C06 6, C07 3, C13 18 (total 60).

Cases to keep in mind (reported, not resolved in UniBOM's favour):
- C04: Grype (B2) can emit it, but its real vulnerability data is not comparable with the synthetic `SYN-` advisories, and B5 excludes Grype, so C04 (4 findings) is not in the set.
- C02: included although 18 of its 21 findings are generic components that a package diff cannot emit; this lowers the baselines' recall.
- C03 and C01: included although some of their findings concern model files and AI-BOM entries that B1 does not read.
- C13: 12 of its 18 findings in this split are chat templates or ONNX external-data paths, which a pickle scanner is not built to find.
- All other classes: no baseline emits them, so they are outside the set; the all-class numbers include them.

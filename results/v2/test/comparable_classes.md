# Recall on comparable classes (C01, C02, C03, C05, C06, C07, C13; n = 51 ground-truth findings, synthetic test split)

| Tool | TP | FN | FP | Recall |
|---|---|---|---|---|
| unibom | 51 | 0 | 0 | 1.000 |
| b1_normalized | 6 | 45 | 0 | 0.118 |
| b1_raw | 6 | 45 | 231 | 0.118 |
| b3 | 8 | 43 | 0 | 0.157 |
| b4 | 13 | 38 | 0 | 0.255 |
| b5 | 27 | 24 | 0 | 0.529 |

## Definition and the 51-finding set
Comparable classes = classes that at least one baseline can emit by design, taken from the `COVERED` table in `bench/baselines.py` (unchanged since its first commit 171d460, which is an ancestor of tag `rules-frozen-v2` and was made after the first freeze, before any test-split evaluation of the baselines): B1 Syft+diff C01-C03, B3 picklescan C13, B4 crypto stand-in C05-C07 (B5 is their union). The rule is applied to every class mechanically; ground-truth findings per class: C01 4, C02 21, C03 5, C05 5, C06 1, C07 7, C13 8 (total 51).

Ambiguous cases (reported, not resolved in UniBOM's favour):
- C04: Grype (B2) can emit it, but its real vulnerability data is not comparable with the synthetic `SYN-` advisories, and B5 excludes Grype, so C04 (5 findings) is not in the set.
- C02: included although 20 of its 21 findings are opaque generic components (ground truth UNVERIFIABLE) that a package diff cannot emit; this lowers the baselines' comparable-class recall (see `results/baseline_error_analysis.md`).
- C03 and C01: included although some of their findings concern model files and AI-BOM entries that B1 does not read.
- C13: included for picklescan only for files with the extensions it is run on (`.pt .pth .pkl .ckpt .bin`).
- C08-C12, C14, C16-C18: no baseline emits them, so they are outside the set; the all-class numbers in Table 2 include them.

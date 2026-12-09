# Results summary (test split, synthetic benchmark)

All numbers are produced by `python -m bench.evaluate`. Benchmark devices, versions and advisories are synthetic.
A finding is a TP if its (class, subject) pair is in the ground truth.

## Overall

| Tool | TP | FP | FN | Precision | Recall | F1 | FNR | FPR (bundle-class) | Status acc. | Median ms | p95 ms |
|---|---|---|---|---|---|---|---|---|---|---|---|
| unibom | 99 | 0 | 1 | 1.000 | 0.990 | 0.995 | 0.010 | 0.000 | 1.000 | 23.0 | 44.3 |
| unibom_no_normalize | 96 | 706 | 4 | 0.120 | 0.960 | 0.213 | 0.040 | 0.215 | 1.000 | 4.4 | 5.0 |
| unibom_no_cross | 96 | 0 | 4 | 1.000 | 0.960 | 0.980 | 0.040 | 0.000 | 0.990 | 4.7 | 5.1 |
| b0 | 0 | 0 | 100 | - | 0.000 | - | 1.000 | 0.000 | - | 3.0 | 3.6 |
| b1_normalized | 6 | 0 | 94 | 1.000 | 0.060 | 0.113 | 0.940 | 0.000 | 1.000 | 760.6 | 1320.3 |
| b1_raw | 6 | 260 | 94 | 0.023 | 0.060 | 0.033 | 0.940 | 0.122 | 1.000 | 762.0 | 960.9 |
| b2 | 4 | 256 | 96 | 0.015 | 0.040 | 0.022 | 0.960 | 0.056 | 1.000 | 1621.8 | 2042.6 |
| b3 | 3 | 0 | 97 | 1.000 | 0.030 | 0.058 | 0.970 | 0.000 | 1.000 | 0.6 | 0.8 |
| b4 | 15 | 0 | 85 | 1.000 | 0.150 | 0.261 | 0.850 | 0.000 | 1.000 | 0.9 | 1.1 |
| b5 | 24 | 0 | 76 | 1.000 | 0.240 | 0.387 | 0.760 | 0.000 | 1.000 | 757.8 | 1030.2 |

## Per-class recall (precision in brackets)

| Class | unibom | unibom_no_normalize | unibom_no_cross | b0 | b1_normalized | b1_raw | b2 | b3 | b4 | b5 |
|---|---|---|---|---|---|---|---|---|---|---|
| C01 Missing component | 1.000 (1.000) | 1.000 (0.025) | 1.000 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (0.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) |
| C02 Incorrect component version (or version not checkable) | 1.000 (1.000) | 1.000 (0.160) | 1.000 (1.000) | 0.000 (-) | 0.167 (1.000) | 0.167 (0.031) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.167 (1.000) |
| C03 Undeclared dependency | 1.000 (1.000) | 0.833 (0.059) | 1.000 (1.000) | 0.000 (-) | 0.333 (1.000) | 0.333 (0.029) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.333 (1.000) |
| C04 Vulnerable component (against an advisory list) | 1.000 (1.000) | 0.875 (0.875) | 1.000 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.500 (0.015) | 0.000 (-) | 0.000 (-) | 0.000 (-) |
| C05 Deprecated cryptographic primitive or protocol version | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 1.000 (1.000) | 1.000 (1.000) |
| C06 Weak key size | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 1.000 (1.000) | 1.000 (1.000) |
| C07 Expired or self-signed certificate | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 1.000 (1.000) | 1.000 (1.000) |
| C08 Missing AI model metadata in the AI-BOM | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) |
| C09 Inconsistent AI model / runtime dependency | 1.000 (1.000) | 1.000 (0.259) | 0.714 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) |
| C10 AI model claim contradicted by the model file (digest, size, format, architecture) | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) |
| C11 Unverifiable provenance claim (model file unreadable, for example encrypted) | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) |
| C12 Wrong or missing licence information | 1.000 (1.000) | 0.000 (0.000) | 1.000 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) |
| C13 Unsafe model format (code-executing pickle opcodes) | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 1.000 (1.000) | 0.000 (-) | 1.000 (1.000) |
| C14 CBOM inconsistent with device evidence or with the SBOM | 0.667 (1.000) | 0.667 (1.000) | 0.333 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) |
| C15 CBOM claims a post-quantum KEM but the TLS configuration offers only classical key exchange | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) |
| C16 Shadow AI model | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) |
| C17 GGUF chat template, tokenizer or file type differs from the AI-BOM claim | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) |

`-` = tool produced no finding and the class has no ground truth in this split, or the tool cannot emit the class.
B2 (Grype) uses real vulnerability data and is not comparable with the synthetic SYN- advisories; B4 is a stand-in script.
B0 checks structure only and never emits taxonomy findings.

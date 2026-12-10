# Results summary (test split, synthetic benchmark)

All numbers are produced by `python -m bench.evaluate`. Benchmark devices, versions and advisories are synthetic.
A finding is a TP if its (class, subject) pair is in the ground truth.

## Overall

| Tool | TP | FP | FN | Precision | Recall | F1 | FNR | FPR (bundle-class) | Status acc. | Median ms | p95 ms |
|---|---|---|---|---|---|---|---|---|---|---|---|
| unibom | 85 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0.000 | 0.000 | 1.000 | 4.7 | 5.6 |
| unibom_no_normalize | 84 | 708 | 1 | 0.106 | 0.988 | 0.192 | 0.012 | 0.208 | 1.000 | 4.5 | 5.1 |
| unibom_no_cross | 84 | 0 | 1 | 1.000 | 0.988 | 0.994 | 0.012 | 0.000 | 1.000 | 4.7 | 5.4 |
| b0 | 0 | 0 | 85 | - | 0.000 | - | 1.000 | 0.000 | - | 2.7 | 3.2 |
| b1_normalized | 7 | 0 | 78 | 1.000 | 0.082 | 0.152 | 0.918 | 0.000 | 1.000 | 452.8 | 571.8 |
| b1_raw | 7 | 261 | 78 | 0.026 | 0.082 | 0.040 | 0.918 | 0.117 | 1.000 | 438.6 | 496.5 |
| b2 | 3 | 261 | 82 | 0.011 | 0.035 | 0.017 | 0.965 | 0.058 | 1.000 | 1319.8 | 1963.6 |
| b3 | 5 | 0 | 80 | 1.000 | 0.059 | 0.111 | 0.941 | 0.000 | 1.000 | 0.5 | 0.7 |
| b4 | 14 | 0 | 71 | 1.000 | 0.165 | 0.283 | 0.835 | 0.000 | 1.000 | 0.9 | 1.4 |
| b5 | 26 | 0 | 59 | 1.000 | 0.306 | 0.468 | 0.694 | 0.000 | 1.000 | 469.7 | 570.2 |

## Informational C15 (quantum-vulnerable public-key assets, REVIEW; excluded from the numbers above)

| Tool | TP | FP | FN | Precision | Recall |
|---|---|---|---|---|---|
| unibom | 364 | 0 | 0 | 1.000 | 1.000 |
| unibom_no_normalize | 364 | 0 | 0 | 1.000 | 1.000 |
| unibom_no_cross | 364 | 0 | 0 | 1.000 | 1.000 |

## Per-class recall (precision in brackets)

| Class | unibom | unibom_no_normalize | unibom_no_cross | b0 | b1_normalized | b1_raw | b2 | b3 | b4 | b5 |
|---|---|---|---|---|---|---|---|---|---|---|
| C01 Missing component | 1.000 (1.000) | 1.000 (0.033) | 1.000 (1.000) | 0.000 (-) | 0.333 (1.000) | 0.333 (0.014) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.333 (1.000) |
| C02 Incorrect component version (or version not checkable) | 1.000 (1.000) | 1.000 (0.148) | 1.000 (1.000) | 0.000 (-) | 0.250 (1.000) | 0.250 (0.042) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.250 (1.000) |
| C03 Undeclared dependency | 1.000 (1.000) | 1.000 (0.033) | 1.000 (1.000) | 0.000 (-) | 0.333 (1.000) | 0.333 (0.014) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.333 (1.000) |
| C04 Vulnerable component (against an advisory list) | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.500 (0.011) | 0.000 (-) | 0.000 (-) | 0.000 (-) |
| C05 Deprecated cryptographic primitive or protocol version | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.500 (1.000) | 0.500 (1.000) |
| C06 Weak key size | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 1.000 (1.000) | 1.000 (1.000) |
| C07 Expired or self-signed certificate | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 1.000 (1.000) | 1.000 (1.000) |
| C08 Missing AI model metadata in the AI-BOM | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) |
| C09 Inconsistent AI model / runtime dependency | 1.000 (1.000) | 1.000 (0.182) | 0.750 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) |
| C10 AI model claim contradicted by the model file (digest, size, format, architecture) | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) |
| C11 Unverifiable provenance claim (model file unreadable, for example encrypted) | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) |
| C12 Wrong or missing licence information | 1.000 (1.000) | 0.857 (0.015) | 1.000 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) |
| C13 Unsafe model content | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 1.000 (1.000) | 0.000 (-) | 1.000 (1.000) |
| C14 CBOM inconsistent with device evidence or with the SBOM | - | - | - | - | - | - | - | - | - | - |
| C16 Shadow AI model | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) |
| C17 GGUF chat template, tokenizer or file type differs from the AI-BOM claim | - | - | - | - | - | - | - | - | - | - |
| C18 CBOM post-quantum claim contradicted by the TLS configuration or by the crypto library in the SBOM | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) |

`-` = tool produced no finding and the class has no ground truth in this split, or the tool cannot emit the class.
B2 (Grype) uses real vulnerability data and is not comparable with the synthetic SYN- advisories; B4 is a stand-in script.
B0 checks structure only and never emits taxonomy findings.

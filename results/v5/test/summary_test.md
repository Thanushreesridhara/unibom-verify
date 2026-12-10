# Results summary (test split, synthetic benchmark)

All numbers are produced by `python -m bench.evaluate`. Benchmark devices, versions and advisories are synthetic.
A finding is a TP if its (class, subject) pair is in the ground truth.

## Overall

| Tool | TP | FP | FN | Precision | Recall | F1 | FNR | FPR (bundle-class) | Status acc. | Median ms | p95 ms |
|---|---|---|---|---|---|---|---|---|---|---|---|
| unibom | 100 | 0 | 3 | 1.000 | 0.971 | 0.985 | 0.029 | 0.000 | 1.000 | 12.3 | 20.4 |
| unibom_no_normalize | 100 | 671 | 3 | 0.130 | 0.971 | 0.229 | 0.029 | 0.186 | 1.000 | 4.7 | 5.4 |
| unibom_no_cross | 91 | 0 | 12 | 1.000 | 0.883 | 0.938 | 0.117 | 0.000 | 0.956 | 4.7 | 5.5 |
| b0 | 0 | 0 | 103 | - | 0.000 | - | 1.000 | 0.000 | - | 3.0 | 3.9 |
| b1_normalized | 6 | 0 | 97 | 1.000 | 0.058 | 0.110 | 0.942 | 0.000 | 1.000 | 456.3 | 553.4 |
| b1_raw | 6 | 231 | 97 | 0.025 | 0.058 | 0.035 | 0.942 | 0.102 | 1.000 | 458.4 | 602.8 |
| b2 | 1 | 259 | 102 | 0.004 | 0.010 | 0.006 | 0.990 | 0.061 | 1.000 | 1355.4 | 1591.1 |
| b3 | 3 | 0 | 100 | 1.000 | 0.029 | 0.057 | 0.971 | 0.000 | 1.000 | 0.6 | 0.7 |
| b4 | 7 | 0 | 96 | 1.000 | 0.068 | 0.127 | 0.932 | 0.000 | 1.000 | 0.8 | 1.0 |
| b5 | 16 | 0 | 87 | 1.000 | 0.155 | 0.269 | 0.845 | 0.000 | 1.000 | 457.1 | 537.0 |

## Informational C15 (quantum-vulnerable public-key assets, REVIEW; excluded from the numbers above)

| Tool | TP | FP | FN | Precision | Recall |
|---|---|---|---|---|---|
| unibom | 362 | 3 | 0 | 0.992 | 1.000 |
| unibom_no_normalize | 362 | 3 | 0 | 0.992 | 1.000 |
| unibom_no_cross | 362 | 3 | 0 | 0.992 | 1.000 |

## Per-class recall (precision in brackets)

| Class | unibom | unibom_no_normalize | unibom_no_cross | b0 | b1_normalized | b1_raw | b2 | b3 | b4 | b5 |
|---|---|---|---|---|---|---|---|---|---|---|
| C01 Missing component | 1.000 (1.000) | 1.000 (0.049) | 1.000 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (0.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) |
| C02 Incorrect component version (or version not checkable) | 1.000 (1.000) | 1.000 (0.150) | 1.000 (1.000) | 0.000 (-) | 0.143 (1.000) | 0.143 (0.025) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.143 (1.000) |
| C03 Undeclared dependency | 1.000 (1.000) | 1.000 (0.049) | 1.000 (1.000) | 0.000 (-) | 1.000 (1.000) | 1.000 (0.051) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 1.000 (1.000) |
| C04 Vulnerable component (against an advisory list) | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.250 (0.004) | 0.000 (-) | 0.000 (-) | 0.000 (-) |
| C05 Deprecated cryptographic primitive or protocol version | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.167 (1.000) | 0.167 (1.000) |
| C06 Weak key size | 0.500 (1.000) | 0.500 (1.000) | 0.500 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.500 (1.000) | 0.500 (1.000) |
| C07 Expired or self-signed certificate | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 1.000 (1.000) | 1.000 (1.000) |
| C08 Missing AI model metadata in the AI-BOM | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) |
| C09 Inconsistent AI model / runtime dependency | 1.000 (1.000) | 1.000 (0.429) | 0.667 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) |
| C10 AI model claim contradicted by the model file (digest, size, format, architecture) | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) |
| C11 Unverifiable provenance claim (model file unreadable, for example encrypted) | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) |
| C12 Wrong or missing licence information | 1.000 (1.000) | 1.000 (0.007) | 1.000 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) |
| C13 Unsafe model content | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.167 (1.000) | 0.000 (-) | 0.167 (1.000) |
| C14 CBOM inconsistent with device evidence or with the SBOM | 1.000 (1.000) | 1.000 (1.000) | 0.500 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) |
| C16 Shadow AI model | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) |
| C17 GGUF chat template, tokenizer or file type differs from the AI-BOM claim | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) |
| C18 CBOM post-quantum claim contradicted by the TLS configuration or by the crypto library in the SBOM | 1.000 (1.000) | 1.000 (1.000) | 0.500 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) |

`-` = tool produced no finding and the class has no ground truth in this split, or the tool cannot emit the class.
B2 (Grype) uses real vulnerability data and is not comparable with the synthetic SYN- advisories; B4 is a stand-in script.
B0 checks structure only and never emits taxonomy findings.

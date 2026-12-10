# Results summary (dev split, synthetic benchmark)

All numbers are produced by `python -m bench.evaluate`. Benchmark devices, versions and advisories are synthetic.
A finding is a TP if its (class, subject) pair is in the ground truth.

## Overall

| Tool | TP | FP | FN | Precision | Recall | F1 | FNR | FPR (bundle-class) | Status acc. | Median ms | p95 ms |
|---|---|---|---|---|---|---|---|---|---|---|---|
| unibom | 100 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0.000 | 0.000 | 1.000 | 4.8 | 5.6 |
| unibom_no_normalize | 98 | 736 | 2 | 0.118 | 0.980 | 0.210 | 0.020 | 0.189 | 1.000 | 4.6 | 5.3 |
| unibom_no_cross | 91 | 0 | 9 | 1.000 | 0.910 | 0.953 | 0.090 | 0.000 | 0.989 | 4.8 | 5.3 |

## Informational C15 (quantum-vulnerable public-key assets, REVIEW; excluded from the numbers above)

| Tool | TP | FP | FN | Precision | Recall |
|---|---|---|---|---|---|
| unibom | 308 | 0 | 0 | 1.000 | 1.000 |
| unibom_no_normalize | 308 | 0 | 0 | 1.000 | 1.000 |
| unibom_no_cross | 308 | 0 | 0 | 1.000 | 1.000 |

## Per-class recall (precision in brackets)

| Class | unibom | unibom_no_normalize | unibom_no_cross |
|---|---|---|---|
| C01 Missing component | 1.000 (1.000) | 1.000 (0.099) | 1.000 (1.000) |
| C02 Incorrect component version (or version not checkable) | 1.000 (1.000) | 1.000 (0.138) | 1.000 (1.000) |
| C03 Undeclared dependency | 1.000 (1.000) | 1.000 (0.039) | 1.000 (1.000) |
| C04 Vulnerable component (against an advisory list) | 1.000 (1.000) | 0.750 (0.750) | 1.000 (1.000) |
| C05 Deprecated cryptographic primitive or protocol version | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) |
| C06 Weak key size | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) |
| C07 Expired or self-signed certificate | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) |
| C08 Missing AI model metadata in the AI-BOM | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) |
| C09 Inconsistent AI model / runtime dependency | 1.000 (1.000) | 1.000 (0.222) | 0.750 (1.000) |
| C10 AI model claim contradicted by the model file (digest, size, format, architecture) | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) |
| C11 Unverifiable provenance claim (model file unreadable, for example encrypted) | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) |
| C12 Wrong or missing licence information | 1.000 (1.000) | 1.000 (0.011) | 1.000 (1.000) |
| C13 Unsafe model content | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) |
| C14 CBOM inconsistent with device evidence or with the SBOM | 1.000 (1.000) | 1.000 (1.000) | 0.800 (1.000) |
| C16 Shadow AI model | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) |
| C17 GGUF chat template, tokenizer or file type differs from the AI-BOM claim | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) |
| C18 CBOM post-quantum claim contradicted by the TLS configuration or by the crypto library in the SBOM | 1.000 (1.000) | 1.000 (1.000) | 0.250 (1.000) |

`-` = tool produced no finding and the class has no ground truth in this split, or the tool cannot emit the class.
B2 (Grype) uses real vulnerability data and is not comparable with the synthetic SYN- advisories; B4 is a stand-in script.
B0 checks structure only and never emits taxonomy findings.

# Results summary (dev split, synthetic benchmark)

All numbers are produced by `python -m bench.evaluate`. Benchmark devices, versions and advisories are synthetic.
A finding is a TP if its (class, subject) pair is in the ground truth.

## Overall

| Tool | TP | FP | FN | Precision | Recall | F1 | FNR | FPR (bundle-class) | Status acc. | Median ms | p95 ms |
|---|---|---|---|---|---|---|---|---|---|---|---|
| unibom | 108 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0.000 | 0.000 | 1.000 | 5.0 | 7.2 |
| unibom_no_normalize | 107 | 731 | 1 | 0.128 | 0.991 | 0.226 | 0.009 | 0.195 | 1.000 | 4.7 | 5.3 |
| unibom_no_cross | 91 | 0 | 17 | 1.000 | 0.843 | 0.915 | 0.157 | 0.000 | 0.956 | 5.0 | 6.7 |

## Informational C15 (quantum-vulnerable public-key assets, REVIEW; excluded from the numbers above)

| Tool | TP | FP | FN | Precision | Recall |
|---|---|---|---|---|---|
| unibom | 311 | 0 | 0 | 1.000 | 1.000 |
| unibom_no_normalize | 311 | 0 | 0 | 1.000 | 1.000 |
| unibom_no_cross | 311 | 0 | 0 | 1.000 | 1.000 |

## Per-class recall (precision in brackets)

| Class | unibom | unibom_no_normalize | unibom_no_cross |
|---|---|---|---|
| C01 Missing component | 1.000 (1.000) | 1.000 (0.040) | 1.000 (1.000) |
| C02 Incorrect component version (or version not checkable) | 1.000 (1.000) | 1.000 (0.134) | 1.000 (1.000) |
| C03 Undeclared dependency | 1.000 (1.000) | 1.000 (0.040) | 1.000 (1.000) |
| C04 Vulnerable component (against an advisory list) | 1.000 (1.000) | 0.889 (0.889) | 1.000 (1.000) |
| C05 Deprecated cryptographic primitive or protocol version | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) |
| C06 Weak key size | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) |
| C07 Expired or self-signed certificate | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) |
| C08 Missing AI model metadata in the AI-BOM | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) |
| C09 Inconsistent AI model / runtime dependency | 1.000 (1.000) | 1.000 (0.391) | 0.444 (1.000) |
| C10 AI model claim contradicted by the model file (digest, size, format, architecture) | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) |
| C11 Unverifiable provenance claim (model file unreadable, for example encrypted) | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) |
| C12 Wrong or missing licence information | 1.000 (1.000) | 1.000 (0.007) | 1.000 (1.000) |
| C13 Unsafe model content | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) |
| C14 CBOM inconsistent with device evidence or with the SBOM | 1.000 (1.000) | 1.000 (1.000) | 0.000 (-) |
| C16 Shadow AI model | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) |
| C17 GGUF chat template, tokenizer or file type differs from the AI-BOM claim | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) |
| C18 CBOM post-quantum claim contradicted by the TLS configuration or by the crypto library in the SBOM | 1.000 (1.000) | 1.000 (1.000) | 0.333 (1.000) |

`-` = tool produced no finding and the class has no ground truth in this split, or the tool cannot emit the class.
B2 (Grype) uses real vulnerability data and is not comparable with the synthetic SYN- advisories; B4 is a stand-in script.
B0 checks structure only and never emits taxonomy findings.

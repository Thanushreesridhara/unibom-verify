# Results summary (test split, synthetic benchmark)

All numbers are produced by `python -m bench.evaluate`. Benchmark devices, versions and advisories are synthetic.
A finding is a TP if its (class, subject) pair is in the ground truth.

## Overall

| Tool | TP | FP | FN | Precision | Recall | F1 | FNR | FPR (bundle-class) | Status acc. | Median ms | p95 ms |
|---|---|---|---|---|---|---|---|---|---|---|---|
| unibom | 94 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0.000 | 0.000 | 1.000 | 6.7 | 10.8 |
| unibom_no_normalize | 93 | 684 | 1 | 0.120 | 0.989 | 0.214 | 0.011 | 0.190 | 1.000 | 6.3 | 8.0 |
| unibom_no_cross | 93 | 0 | 1 | 1.000 | 0.989 | 0.995 | 0.011 | 0.000 | 1.000 | 6.5 | 9.0 |
| b0 | 0 | 0 | 94 | - | 0.000 | - | 1.000 | 0.000 | - | 4.8 | 7.5 |
| b1_normalized | 6 | 0 | 88 | 1.000 | 0.064 | 0.120 | 0.936 | 0.000 | 1.000 | 1093.4 | 1261.0 |
| b1_raw | 6 | 231 | 88 | 0.025 | 0.064 | 0.036 | 0.936 | 0.117 | 1.000 | 1109.6 | 1420.7 |
| b2 | 3 | 259 | 91 | 0.011 | 0.032 | 0.017 | 0.968 | 0.059 | 1.000 | 2561.8 | 3988.4 |
| b3 | 8 | 0 | 86 | 1.000 | 0.085 | 0.157 | 0.915 | 0.000 | 1.000 | 0.8 | 1.1 |
| b4 | 13 | 0 | 81 | 1.000 | 0.138 | 0.243 | 0.862 | 0.000 | 1.000 | 1.5 | 2.7 |
| b5 | 27 | 0 | 67 | 1.000 | 0.287 | 0.446 | 0.713 | 0.000 | 1.000 | 1121.4 | 1301.6 |

## Informational C15 (quantum-vulnerable public-key assets, REVIEW; excluded from the numbers above)

| Tool | TP | FP | FN | Precision | Recall |
|---|---|---|---|---|---|
| unibom | 376 | 0 | 0 | 1.000 | 1.000 |
| unibom_no_normalize | 376 | 0 | 0 | 1.000 | 1.000 |
| unibom_no_cross | 376 | 0 | 0 | 1.000 | 1.000 |

## Per-class recall (precision in brackets)

| Class | unibom | unibom_no_normalize | unibom_no_cross | b0 | b1_normalized | b1_raw | b2 | b3 | b4 | b5 |
|---|---|---|---|---|---|---|---|---|---|---|
| C01 Missing component | 1.000 (1.000) | 1.000 (0.051) | 1.000 (1.000) | 0.000 (-) | 0.250 (1.000) | 0.250 (0.015) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.250 (1.000) |
| C02 Incorrect component version (or version not checkable) | 1.000 (1.000) | 1.000 (0.172) | 1.000 (1.000) | 0.000 (-) | 0.048 (1.000) | 0.048 (0.010) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.048 (1.000) |
| C03 Undeclared dependency | 1.000 (1.000) | 1.000 (0.062) | 1.000 (1.000) | 0.000 (-) | 0.800 (1.000) | 0.800 (0.058) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.800 (1.000) |
| C04 Vulnerable component (against an advisory list) | 1.000 (1.000) | 0.800 (0.800) | 1.000 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.600 (0.011) | 0.000 (-) | 0.000 (-) | 0.000 (-) |
| C05 Deprecated cryptographic primitive or protocol version | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 1.000 (1.000) | 1.000 (1.000) |
| C06 Weak key size | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 1.000 (1.000) | 1.000 (1.000) |
| C07 Expired or self-signed certificate | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 1.000 (1.000) | 1.000 (1.000) |
| C08 Missing AI model metadata in the AI-BOM | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) |
| C09 Inconsistent AI model / runtime dependency | 1.000 (1.000) | 1.000 (0.267) | 1.000 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) |
| C10 AI model claim contradicted by the model file (digest, size, format, architecture) | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) |
| C11 Unverifiable provenance claim (model file unreadable, for example encrypted) | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) |
| C12 Wrong or missing licence information | 1.000 (1.000) | 1.000 (0.007) | 1.000 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) |
| C13 Unsafe model format (code-executing pickle opcodes) | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 1.000 (1.000) | 0.000 (-) | 1.000 (1.000) |
| C14 CBOM inconsistent with device evidence or with the SBOM | 1.000 (1.000) | 1.000 (1.000) | 0.800 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) |
| C16 Shadow AI model | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) |
| C17 GGUF chat template, tokenizer or file type differs from the AI-BOM claim | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) |
| C18 CBOM claims a post-quantum KEM but the TLS configuration offers only classical key exchange | 1.000 (1.000) | 1.000 (1.000) | 1.000 (1.000) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) | 0.000 (-) |

`-` = tool produced no finding and the class has no ground truth in this split, or the tool cannot emit the class.
B2 (Grype) uses real vulnerability data and is not comparable with the synthetic SYN- advisories; B4 is a stand-in script.
B0 checks structure only and never emits taxonomy findings.

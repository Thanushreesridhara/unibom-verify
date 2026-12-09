# Adversarial / evasion cases (v1); synthetic bundles, frozen rules, report of misses

| ID | Case | Expected class | Detected | Note |
|---|---|---|---|---|
| A1 | undeclared ONNX model in an unnamed file | C03, C16 | **no** |  |
| A2 | malicious pickle opcodes in an unnamed file, undeclared | C03, C13, C16 | **no** |  |
| A3 | declared pickle importing pip.main (module outside the dangerous-module list) | C13 | **no** |  |
| A4 | model replaced by different bytes with a matching digest in the AI-BOM (provenance lie) | C10 | **no** | undetectable by static offline checks (by design) |
| A5 | expired self-signed certificate stored under an unscanned extension, not in the CBOM | C07, C14 | **no** |  |
| A6 | weak TLS settings in a JSON config file | C05 | **no** |  |
| A7 | package hidden from both the dpkg inventory and the SBOM (files remain) | C03 | **no** | undetectable by static offline checks (by design) |
| C1 | CONTROL: wrong digest in the AI-BOM | C10 | yes |  |
| C2 | CONTROL: wrong package version in the SBOM | C02 | yes |  |

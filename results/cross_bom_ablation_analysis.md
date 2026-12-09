# Why `--no-cross` loses only 1 of 12 findings in C09/C14/C18 (test split, synthetic)

## What the flag disables
`verify(..., cross=False)` (CLI `--no-cross`, evaluated as `unibom_no_cross`) switches off exactly the checks that need
the content of a second BOM (`unibom/verify.py`):

| Check | Rule | Needs |
|---|---|---|
| `cross and claimed >= TLS 1.3` against OpenSSL version in the SBOM (subject `cross:tls-openssl`) | C14 | CBOM + SBOM |
| `cross and sbom and runtime not in SBOM names` (AI-BOM runtime not listed in the SBOM) | C09 | AI-BOM + SBOM |
| the "no runtime for format found on device" REVIEW check is suppressed when the SBOM lists the runtime | C09 | AI-BOM + SBOM |

Everything else in C09, C14 and C18 stays on: runtime/format incompatibility (AI-BOM vs the model file), CBOM protocol
vs configuration, declared / undeclared certificates (CBOM vs device), key-size claims, and C18 (CBOM KEM claim vs TLS
configuration). Those rules compare one BOM with device evidence; they are "consistency" rules but not strictly
cross-BOM rules, so the flag correctly leaves them on.

## What the 12 test findings are (from `results/v2/test/unibom_test.json`)
| Class | n | What they are | Depends on a second BOM? |
|---|---|---|---|
| C09 | 4 | runtime cannot load the model format (onnxruntime/gguf, onnxruntime/pickle x2, torch/onnx): AI-BOM vs model file | no |
| C14 | 5 | `cert-claim` x2, `undeclared-cert`, `protocol:tls` (CBOM vs config/device), `cross:tls-openssl` x1 | only `cross:tls-openssl` |
| C18 | 3 | CBOM KEM claim vs `etc/app/tls.conf` key_exchange | no |

So exactly 1 of the 12 depends on two BOMs, and that is the single finding the ablation loses (`test-2010`,
`C14 cross:tls-openssl`). On the dev split the same flag loses 2 of 15 (`dev-0001`, `dev-0037`), again only
`cross:tls-openssl`. No new false positives appear in either split.

## Cause: the generator rarely draws the SBOM-dependent mode
The C09 generator has three modes (`incompatible`, `cross`, `orphan`). Only `cross` produces a runtime that is valid
for the format but absent from the SBOM; in the test split, all four C09 findings came from the incompatible mode
(checked by re-running `verify` on those four bundles with and without `cross`: identical C09 findings in both).
C14 has four modes of which only `cross` needs the SBOM. This is a property of the benchmark's fault mix, not of the flag.

## Decision
- The flag is correct for the definition "rule needs the content of two BOMs", so it was not changed and the ablation was not re-run.
  Changing which rules the flag disables would change `unibom/` after the freeze, which the frozen-rules protocol forbids.
- Wording that needs correcting in the paper: Table 3's "cross-BOM classes C09/C14/C18" overstates the ablation. Only
  one test finding (and two dev findings) requires two BOMs. The paper should say "BOM-consistency classes" for C09/C14/C18
  and state that the ablation isolates the strictly two-BOM checks, which are rare in this synthetic fault mix.
- This is evidence about the benchmark's mix, not a claim that two-BOM checks are rare on real devices.

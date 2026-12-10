# Real container images: what happened (case study, run once with the frozen v5 rules)

From `real_images.json` and `real_drift_mutations.json`, produced by `python -m scripts.real_images run`. Four public
images, each with one small real model added by us, and one drift pair. This shows how extraction behaves and where
false positives come from. It is not a prevalence estimate, and says nothing about recall. **The manual audit
(`real_images_audit.csv`) is not done yet**, so the causes below are observations, not audited verdicts.

## Targets and findings

| Image | AI-BOM from | CONFIRMED | REVIEW | UNVERIFIABLE | Added model recognised |
|---|---|---|---|---|---|
| llama.cpp server | cdxgen 13.9.0 | 3 | 241 | 12 | yes (GGUF) |
| ONNX Runtime server v1.0.0 (unmaintained) | cdxgen 13.9.0 | 1 | 1 | 1 | yes (ONNX) |
| Ollama 0.40.20 | our minimal generator (cdxgen and aisbom-cli listed no entry); it came out empty | 3 | 246 | 58 | yes (extensionless GGUF blob, by content) |
| vLLM CPU v0.16.0 | cdxgen 13.9.0 | 1308 | 415 | 6 | yes (safetensors) |

SBOMs: Syft 1.57.2. CBOMs: CBOMkit-theia (it returned no assets for the ONNX Runtime image). Image digests are in
`real_images.json`. Most REVIEW findings on three images are the informational C15 list.

## Large clusters of likely false positives

1. **vLLM, 1294 of 1304 "declared but missing" (C01 CONFIRMED).** cdxgen lists model names it finds in Python and
   JavaScript source code as AI-BOM models, located at `file#Lnn`. Our adapter passed that location on as the model
   file, and the rule reports the "file" as missing. The fault is in the adapter and in what the tool counts as a model.
2. **vLLM, 10 other C01:** 9 Windows launcher executables that Syft lists without a package identifier, and a test
   fixture package.
3. **vLLM, 83 "unlisted model" reviews (C03):** all are Tcl text-encoding files. Their extension `.enc` is one we
   treat as an encrypted model.
4. **Ollama, 6 "unlisted model" reviews (C03):** the manifest and the small config, template, licence and parameter
   blobs in Ollama's model folder.
5. **vLLM, 2 shadow-model reviews (C16):** grammar tables of Python's `lib2to3`, stored as pickles.

## Detection gaps

- **Drift: 1 of 5 package changes found.** The 4 misses are Ubuntu revision updates (`1.42.13-1ubuntu1` to
  `1.42.13-1ubuntu1.1`). Version normalisation treats them as equal, so a security patch update goes unnoticed. This
  did not show on the synthetic benchmark.
- **Ollama:** neither third-party tool listed the model, so there was no AI-BOM claim to check; the model was
  reported only as undeclared.
- **vLLM:** `config.json` and `tokenizer_config.json` are not inspected, so a chat template stored there is not scanned.

## Mutation tests (semi-synthetic)

11 of 11 applicable changes were detected (a runtime library removed from the SBOM, a model hash altered, a TLS 1.0
config added). The hash change did not apply to Ollama, whose AI-BOM had no model entry.

## Runtime

1.7 s to 8.8 s per image for the verification itself.

No rule or script was changed after seeing these results.

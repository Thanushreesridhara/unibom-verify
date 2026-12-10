# Extra real baselines on the synthetic test split

Versions: modelscan, version 0.8.8; sbomqs v2.1.4. Synthetic benchmark, not a detection rate.

- **ModelScan, class C13** (18 ground-truth findings, of which 12 are chat templates or ONNX external data, which it does not target): TP 3, FP 0, FN 15. It scans a copy renamed `.pkl`, because its PyTorch scanner skips raw pickle streams under `.pt` / `.bin` names. It cannot emit other classes.
- **sbomqs** scores SBOM quality and emits no taxonomy findings. Mean score on SBOMs with a verification fault (C01-C04, C12; n=29) 4.080, without (n=31) 4.082; ranges [4.062, 4.099] vs [4.066, 4.099], which overlap: the quality score does not separate wrong content from right.

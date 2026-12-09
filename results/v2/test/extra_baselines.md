# Extra real baselines on the synthetic test split

Versions: modelscan, version 0.8.8; sbomqs v2.1.4. Synthetic benchmark, not a detection rate.

- **ModelScan, class C13** (8 ground-truth findings): TP 8, FP 0, FN 0. It scans a copy renamed `.pkl`; on the `.pt`/`.bin` names the benchmark uses, its PyTorch scanner skips raw pickle streams and finds 0/8 (first run of this script, before the rename). It cannot emit other classes.
- **sbomqs** scores SBOM quality and emits no taxonomy findings. Mean score on SBOMs with a verification fault (C01-C04, C12; n=31) 4.079, without (n=29) 4.081; ranges [4.062, 4.091] vs [4.079, 4.091] overlap completely: a quality score does not detect wrong content.

Not run: EMBA and FACT (firmware analysers). Both need a container stack and long analyses, are not BOM verifiers, and the install was not attempted within the time box.

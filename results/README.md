# results/

- `results/v5/` holds the **current held-out numbers**: rules v5 (tag `rules-frozen-v5`) on the stratified synthetic test split with seeds 4000-4059, run once (`v5/test/`), the dev split (`v5/dev/`), the error analysis, the post-quantum readout, the C15 reconciliation, the real container images (`real_images*`, `real_drift_mutations.json`, `real_classic_ml.*`) and their manual audit. The v5 rules were written after the v4 results had been seen. The paper's tables are generated from these files and the folders below by `paper/gen_tables.py`.
- `results/v6-posthoc/` is **post-hoc** (tag `posthoc-v6`): the same data after fixes that were made because of the v5 real-image audit. Not a held-out result.
- `results/v7-posthoc/` is **post-hoc** (tags `rules-frozen-v7`, `posthoc-v7`): a second round of fixes (synthetic dev split only), then one unseen image (Piper) run once, with its audit.
- `results/emba/`: EMBA compared with Syft and UniBOM-Verify.
- `results/g7/`: the 50 G7 minimum elements for an SBOM for AI, mapped to the tool's checks (`scripts/g7_mapping.py`).
- `results/v4/` is **historical (v4)**: tag `rules-frozen-v4`, test seeds 3000-3059, run once, including the evasion cases (`evasion.md`), which were not repeated for v5.
- `results/v2/` is **historical (v2)**: tag `rules-frozen-v2`, test seeds 2000-2059.
- Top-level `*_test.json`, `summary*.md`, `b?_test.json`, `error_analysis.md`, `fig_recall_test.pdf` and `real_firmware_v1.*` are **historical (v1)**: the initial rules (tag `rules-frozen`) on test seeds 1000-1059.
- Real-file results from earlier versions, still cited by the paper: `real_firmware_v1.*` and `real_firmware_v2.*` (OpenWrt), `real_coverage.*` (rules v2), `heldout_v3.*` (Ubuntu Base, run once, tag `rules-frozen-v3`).
- Everything about benchmark devices, package versions and advisories (`SYN-` IDs) is synthetic; the real-file results are small case studies, not detection rates.
- `results/tmp/` is scratch output and is not tracked.

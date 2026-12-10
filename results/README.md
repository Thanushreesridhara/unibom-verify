# results/

- `results/v5/` holds the **current numbers**: rules v5 (tag `rules-frozen-v5`) on the stratified synthetic test split with seeds 4000-4059, run once (`v5/test/`), with the dev split in `v5/dev/`, the error analysis, the post-quantum readout and the C15 reconciliation. The v5 rules were written after the v4 results had been seen.
- `results/v4/` is **historical (v4)**: rules v4 (tag `rules-frozen-v4`) on the synthetic test split with seeds 3000-3059, run once (`v4/test/`), the dev split (`v4/dev/`), the error analysis, the evasion cases, the post-quantum exposure readout and the C15 reconciliation.
- `results/v2/` is **historical (v2)**: rules tag `rules-frozen-v2`, test seeds 2000-2059. The paper's tables are still generated from these files by `paper/gen_tables.py` and have not yet been moved to v4.
- Top-level `*_test.json`, `summary*.md`, `b?_test.json`, `error_analysis.md`, `fig_recall_test.pdf` and `real_firmware_v1.*` are **historical (v1)**: the initial rules (tag `rules-frozen`) on test seeds 1000-1059. They are kept because the paper compares initial and revised rules; do not quote them as current results.
- Real-image files from earlier rule versions: `real_firmware_v2.*`, `real_check.*`, `real_resources.*`, `real_coverage.*`, `adversarial_v2.*` (rules v2), `heldout_v3.*` (run once, tag `rules-frozen-v3`), `adversarial_v1.*` (v1). None of them was produced with the v4 rules.
- Everything about benchmark devices, package versions and advisories (`SYN-` IDs) is synthetic; the real-firmware files are small samples, not detection rates.
- `results/tmp/` is scratch output and is not tracked.

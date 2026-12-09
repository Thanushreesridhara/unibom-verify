# results/

- `results/v2/` holds the **current numbers**: the revised rules (tag `rules-frozen-v2`) on the fresh synthetic test split (seeds 2000-2059, run once), with the dev split in `v2/dev/`, the C15 exposure readout, and the analyses derived from them (`v2/test/comparable_classes.*`, `extra_baselines.*`, `cbomkit_theia.*`). The paper's tables are generated from these files by `paper/gen_tables.py`.
- Top-level `*_test.json`, `summary*.md`, `b?_test.json`, `error_analysis.md`, `fig_recall_test.pdf` and `real_firmware_v1.*` are **historical (v1)**: the initial rules (tag `rules-frozen`) on test seeds 1000-1059. They are kept because the paper compares initial and revised rules; do not quote them as current results.
- Real-image files that apply to the revised rules and are also current: `real_firmware_v2.*`, `real_check.*`, `real_resources.*`, `real_coverage.*`, `heldout_v3.*` (run once, tag `rules-frozen-v3`), `adversarial_v2.*` (`adversarial_v1.*` is historical).
- Everything about benchmark devices, package versions and advisories (`SYN-` IDs) is synthetic; the real-firmware files are small samples, not detection rates.
- `results/tmp/` is scratch output and is not tracked.

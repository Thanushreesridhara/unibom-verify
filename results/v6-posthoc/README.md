# Results after the post-hoc fixes

The fixes (see `docs/SPEC.md`) were made because of the v5 real-image audit. Nothing here is a held-out result;
the held-out results are in `../v5/`.

- `dev/`, `test/`: the synthetic splits run again as a regression check. The test split was re-run with `--force`,
  which overrides the run-once guard, into this separate folder.
- `before_after.md`, `real_images.json`, `real_drift_mutations.json`: the four real images run again.
- `real_images_audit_rubric.csv`: a new audit sample from that run.

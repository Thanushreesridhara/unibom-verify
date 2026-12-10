# Audit rubric for the real-image findings

Sheet to mark: `real_images_audit_rubric.csv` (the same 30 sampled findings, verdict and cause blank).

- **TP**: the tool's statement is true.
- **FP**: the statement is false or misleading. Give the cause.
- A TP whose finding is harmless, or whose BOM entry is generator noise, gets a cause that starts with `LOW-VALUE:`.

Results are reported per stratum (image and class) and per class, with denominators. No overall rate is given.
CONFIRMED findings on AI-BOM entries whose only support is a source-code occurrence are a design limitation;
the rules are not changed.

## Who and when

One author audits, not blinded. The rubric was written by the tool's developer.

It was written on 10 December 2026, **after** a first pass of verdicts on the same 30 findings had been recorded
(commit `67e4672`, `real_images_audit.csv`). It was therefore not fixed before the findings were seen. The first
pass is kept unchanged.

# Two real scikit-learn model files (case study, run once, frozen v5 rules)

From `real_classic_ml.json`, produced by `python -m scripts.real_classic_ml run`. Selection rule in that script. The
files were never loaded. Two files are an illustration, not a measure of anything.

AI-BOM: cdxgen 13.9.0 listed neither file; both AI-BOMs come from the fallback, aisbom-cli 1.8.1.

| File | Recognised as | Findings |
|---|---|---|
| `churn_model.pkl` (39 MB) | pickle | C13 REVIEW (imports outside the plain-weights allowlist), C09 REVIEW (no runtime, the bundle holds only the model), C08 (AI-BOM lacks version, licence, source) |
| `sklearn_model.joblib` (1.5 MB) | not recognised | C11 UNVERIFIABLE, C08 |

## What this shows

- **Detection gap:** the `.joblib` extension is not recognised, so the file's contents are not inspected. It is
  reported as UNVERIFIABLE, not as clean. Not fixed (rules frozen).
- **Noisy review:** the C13 REVIEW on the `.pkl` is caused by ordinary scikit-learn and NumPy classes
  (for example `RandomForestClassifier`), which the allowlist for plain weights does not contain. Any scikit-learn
  model would likely get it. No dangerous import was found.
- Some import names in the evidence (`dtype.dtype`, `ndarray.dtype`) look garbled. A likely cause is that the static
  reader pairs the last two strings when a pickle reuses earlier ones; this was not investigated.
- C09 reflects how the bundle was built (no software installed) and says nothing about the model.

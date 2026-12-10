# Error analysis, v5 test split (synthetic benchmark, 60 bundles, seeds 4000-4059)

Rules, generator and real-image script frozen at git tag `rules-frozen-v5` (commit e070bfd), pushed before the split
was generated. The split was evaluated once, in one pass. Numbers come from the files in `results/v5/test/`.
All devices, versions and advisories are synthetic.

## What this evaluation is, and is not

- **v5 rules were written after the v4 test results and the v4 evasion results had been seen.** No rule was derived
  from an evasion case, and no v5 rule covers one.
- The split is **stratified**: each of 28 fault strata appears 3 times (`strata_test.json`), 15 bundles are clean.
  The class mix is therefore chosen, not natural, and numbers are not comparable one-to-one with v4's random draw.
- One variant is **deliberately uncovered**: a 1024-bit DH group.
- The same author wrote generator and rules.
- Grype 0.122.1 used a database built 2026-12-10; Syft 1.57.2. Update checks were switched off.

## UniBOM-Verify: 100 TP, 0 FP, 3 FN (status accuracy 1.000)

| Type | Bundles | (class, subject) | Cause |
|---|---|---|---|
| FN | test-4000, test-4006, test-4009 | C06, `etc/app/tls.conf:dh_params` | The deliberately uncovered variant: no rule looks at 1024-bit DH groups. |

## Informational C15: 362 TP, 3 FP, 0 FN

| Type | Bundles | Subject | Cause |
|---|---|---|---|
| FP | test-4015, test-4040, test-4042 | `opt/models/weights.data` | Benchmark artefact. In the test variant of the hardlink fault the weights file is a hard link to the CA certificate (the dev variant links a config file). The extractor recognises certificates by content and reports the key at this second path too; the ground truth lists it only once. Counted as FP; nothing was changed. |

The counts reconcile (`../c15_reconciliation.md`): (251 device assets - 3 weak RSA keys) + 117 CBOM entries = 365.

## Ablations

| Variant | TP | FP | FN | Cause |
|---|---|---|---|---|
| `--no-normalize` | 100 | 671 | 3 | FP: formatting differences read as faults (C12 424, C02 119, C01 58, C03 58, C09 12). Same 3 misses. |
| `--no-cross` | 91 | 0 | 12 | 9 more misses, 3 each: ONNX opset vs onnxruntime (C09), TLS 1.3 vs old OpenSSL (C14), post-quantum claim vs OpenSSL (C18). Status accuracy drops to 0.956: 4 findings that need the SBOM to be CONFIRMED stay REVIEW (3 version-dependent CVE checks, 1 missing runtime). |

## Baselines

| Tool | TP | FP | FN | Cause of errors |
|---|---|---|---|---|
| B0 schema validator | 0 | 0 | 103 | Checks structure only. |
| B1 Syft+diff, normalised | 6 | 0 | 97 | Covers C01-C03 only; 18 C02 are generic components a package diff cannot see; 3 C01 are model files. |
| B1 Syft+diff, raw match | 6 | 231 | 97 | Same misses; FP from name and version formatting (C02 119, C01 56, C03 56). |
| B2 Grype | 1 | 259 | 102 | Real vulnerability data against synthetic versions. Finds 1 of 4 C04 subjects (misses `openssl` once, `paho-mqtt` twice). Not comparable with the synthetic `SYN-` advisories. |
| B3 picklescan | 3 | 0 | 100 | Finds the 3 malicious pickles. The other 15 C13 cases (templates, external data, hardlinks, custom operators) are not pickle imports. |
| B4 crypto stand-in | 7 | 0 | 96 | A script written for this benchmark; of C05-C07 it misses the 3 DHE-512 settings, 2 deprecated CBOM entries and the 3 DH-1024 cases. |
| B5 union (B1 normalised, B3, B4) | 16 | 0 | 87 | No member covers the remaining classes. |

Recall on classes a baseline can emit: `test/comparable_classes.md`. CBOMkit-theia, ModelScan and sbomqs:
`test/cbomkit_theia.md`, `test/extra_baselines.md`.

## Runtime

Median 12.3 ms and p95 20.4 ms per bundle for UniBOM-Verify. The two ablations, measured directly afterwards on the
same bundles, took 4.7 ms median. The cause of the difference was not investigated (a cold start of the first run is
a guess). The synthetic devices are tiny; this says nothing about real images.

## Evasion cases

Not repeated for v5. The v4 result (`../v4/evasion.md`: 1 of 8 caught) stands as a limitation; it is not a second
held-out test.

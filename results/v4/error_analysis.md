# Error analysis, v4 test split (synthetic benchmark, 60 bundles, seeds 3000-3059)

Rules and generator frozen at git tag `rules-frozen-v4` (commit f528601). Numbers come from the JSON files in
`results/v4/test/`. All devices, versions and advisories are synthetic.

## How the run went

UniBOM-Verify, both ablations and B0 were run once. The same command then crashed in baseline B1: Syft exceeded the
300 s timeout on `test-3045` (run on its own it takes about 1 s there; an online update check is the likely cause,
not confirmed). Only B1-B5 were run again, with the update checks of Syft and Grype switched off
(`SYFT_CHECK_FOR_APP_UPDATE=false`, `GRYPE_CHECK_FOR_APP_UPDATE=false`, `GRYPE_DB_AUTO_UPDATE=false`,
`GRYPE_DB_VALIDATE_AGE=false`; Grype database built 2026-12-09). UniBOM-Verify was not run again. The summary table
and figure were then built from all ten JSON files.

## UniBOM-Verify: 85 TP, 0 FP, 0 FN

No false positive and no miss on this split; status accuracy 1.000. The same author wrote generator and rules, so
this shows internal consistency, not a detection rate.

## What this split did not exercise

Faults are drawn at random, so some rules have no case here:

- no C14 and no C17 fault;
- no dangerous chat template, no ONNX external-data path, no post-quantum claim against an old OpenSSL
  (`cross:pqc-openssl`);
- no DH-1024 setting, the variant that is deliberately uncovered;
- one ONNX opset case and one DHE-512 case.

These rules have unit tests and dev-split cases, but no held-out result. The split was not redrawn.

## Ablations

| Variant | TP | FP | FN | Cause |
|---|---|---|---|---|
| `--no-normalize` | 84 | 708 | 1 | FP: formatting differences read as faults (C12 401, C02 115, C01 87, C03 87, C09 18). FN: `test-3015` C12 `pypi:pyyaml`, the declared and installed names no longer match, so the licences are never compared. |
| `--no-cross` | 84 | 0 | 1 | FN: `test-3025` C09 `opt/models/gesture-net.onnx:opset`, which needs the model file and the SBOM's onnxruntime version together. |

## Baselines

| Tool | TP | FP | FN | Cause of errors |
|---|---|---|---|---|
| B0 schema validator | 0 | 0 | 85 | Checks structure only. |
| B1 Syft+diff, normalised | 7 | 0 | 78 | 59 findings are in classes it cannot emit; 15 C02 are generic components that a package diff cannot see; 4 C01/C03 are model files. |
| B1 Syft+diff, raw match | 7 | 261 | 78 | Same misses; FP from name and version formatting (C02 115, C01 73, C03 73). |
| B2 Grype | 3 | 261 | 82 | FP: real vulnerability data matched against synthetic versions. It finds 3 of 6 C04 subjects and misses `paho-mqtt`, `zlib1g` and `curl`. Not comparable with the synthetic `SYN-` advisories. |
| B3 picklescan | 5 | 0 | 80 | Pickle content (C13) only. |
| B4 crypto stand-in | 14 | 0 | 71 | A script written for this benchmark; covers C05-C07 and misses the DHE-512 setting in `test-3004`. |
| B5 union (B1 normalised, B3, B4) | 26 | 0 | 59 | No member covers the remaining classes. |

Recall restricted to classes that a baseline can emit is in `test/comparable_classes.md`; the CBOMkit-theia,
ModelScan and sbomqs comparisons are in `test/cbomkit_theia.md` and `test/extra_baselines.md`.

## Evasion cases

`evasion.md`: 8 synthetic cases written after the freeze, run once, 1 caught. The 7 misses are a pickle inside a zip,
a protocol-0 pickle without a model extension, an allowlisted-module gadget, a planted version string, a DER
certificate, a chat template that builds its dunder names from pieces, and a crypto config outside `etc/`. No rule
was changed.

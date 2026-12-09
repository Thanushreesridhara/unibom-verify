# Error analysis, test split (synthetic benchmark, 60 bundles, seeds 1000-1059)

Produced after the git tag `rules-frozen` (commit 3be5142). The test split was run once with
`python -m bench.evaluate --split test`; no rule or generator change was made afterwards. Numbers come from
`results/unibom_test.json` and the other `results/*_test.json` files. All data is synthetic.

## UniBOM-Verify: 99 TP, 0 FP, 1 FN

| Type | Bundle | (class, subject) | Cause |
|---|---|---|---|
| FN | test-1015 | C14, `protocol:tls` | **Generator/ground-truth inconsistency, not a rule miss.** Three faults were injected (C14, C09, C06). The C14 injection set the CBOM TLS claim to 1.3 while the config says 1.2. The later C06 injection called `replace_leaf`, which calls `rebuild_cbom` and rebuilt the CBOM with the default TLS version 1.2, erasing the C14 claim. `truth.json` still lists C14, but the delivered CBOM and config agree, so there is nothing to find. Verified by reading `bench/data/test-1015/bom/cbom.cdx.json` (TLS version 1.2). |
| FP | none | | |

The miss is reported as it came out and counted in recall (0.990). It was not corrected after the test run, because the
generator is frozen (project rule: dev/test discipline). Without the artefact the recall on this split would be 1.000, but that
corrected figure is not a result of this evaluation. An earlier run of the unmodified starter on this split missed a
different case (an uncovered weak DH group, C06); the frozen generator no longer produces that variant on this split.

Status accuracy on the true positives: 1.000. Per-class counts (TP/FP/FN) are in `results/unibom_test.json`.

## Ablations (test split)

| Variant | TP | FP | FN | Note |
|---|---|---|---|---|
| `--no-normalize` | 96 | 706 | 4 | Benign variations (case, underscores, epochs, licence aliases) become false positives; 3 further misses where `pyyaml` strings differ. |
| `--no-cross` | 96 | 0 | 4 | Loses the cross-BOM findings: C14 `cross:tls-openssl` (test-1000), C09 in test-1001 and test-1015, plus the test-1015 miss above. |

## Baselines (test split)

| Tool | TP | FP | FN | Cause of errors |
|---|---|---|---|---|
| B0 schema validator | 0 | 0 | 100 | Structure only; it emits no taxonomy findings by design. |
| B1 Syft+diff, normalised | 6 | 0 | 94 | Covers only C01-C03 and only package inventories; misses model, crypto and cross-BOM classes. |
| B1 Syft+diff, raw exact match | 6 | 260 | 94 | 126 C02, 67 C01, 67 C03 false positives from name and version formatting differences (e.g. `scikit_learn` vs `scikit-learn`). |
| B2 Grype | 4 | 256 | 96 | Real vulnerability data against synthetic package versions; its C04 matches are real CVEs and not comparable with the synthetic `SYN-` advisories. Report separately. |
| B3 picklescan | 3 | 0 | 97 | C13 only. |
| B4 crypto stand-in | 15 | 0 | 85 | A script written for this benchmark (stand-in): C05-C07 only. |
| B5 union (B1 normalised + B3 + B4) | 24 | 0 | 76 | Union of the above; no tool covers C08-C12 or C14-C17. |

Baseline adapters were fixed once on dev before the test run: Syft omits the deb purl when the rootfs has no
`/etc/os-release`, so the Syft adapter falls back to Syft's `syft:package:type` property.

## Caveats

- The benchmark is synthetic and the same author wrote generator and rules; near-perfect scores show internal
  consistency, not detection rates on real devices.
- Runtime numbers are per bundle on a tiny synthetic device (median 23 ms, p95 44 ms for UniBOM, wall clock including
  evidence extraction); they say nothing about real firmware images.

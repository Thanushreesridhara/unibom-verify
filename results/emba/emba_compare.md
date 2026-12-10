# EMBA compared with UniBOM-Verify

EMBA commit `9eab5f3da486`, image `embeddedanalyzer/emba:2.0.5a`, static SBOM modules only. EMBA does not read
a declared BOM: its SBOM is diffed against the declared one with the code of baseline B1 (docs/SPEC.md).
EMBA writes some package URLs without the `?` before their qualifiers; this is repaired before scoring. The
first scoring did not do that and wrongly counted every OpenWrt version as different. EMBA was not re-run.

## Synthetic test split (60 devices, 0 failed runs): found / false / missed

| Class | EMBA + diff | Syft + diff (B1) | UniBOM-Verify |
|---|---|---|---|
| C01 | 0 / 0 / 3 | 0 / 0 / 3 | 3 / 0 / 0 |
| C02 | 3 / 0 / 18 | 3 / 0 / 18 | 21 / 0 / 0 |
| C03 | 3 / 0 / 0 | 3 / 0 / 0 | 3 / 0 / 0 |

Median EMBA time per device: 33.75 s.

## OpenWrt root filesystems

Ground truth is the `opkg` status file of each image.

| Image | Installed | Listed by EMBA | With the right version | Listed but not installed | Seconds |
|---|---|---|---|---|---|
| x86-23.05.5 | 150 | 150 | 150 | 0 | 64.7 |
| x86-23.05.0 | 150 | 150 | 150 | 0 | 66.8 |
| ath79-23.05.5 | 146 | 146 | 146 | 0 | 65.6 |

Stale-SBOM drift (23.05.0 list against the 23.05.5 filesystem), 81 true differences: EMBA + diff found 81, with 0 false and 0 missed.

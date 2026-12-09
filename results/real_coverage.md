# Entry-level coverage on real rootfs (declared SBOM = Syft's SBOM of the same rootfs)

| Rootfs | Software entries | CONFIRMED | REVIEW | UNVERIFIABLE |
|---|---|---|---|---|
| openwrt-23.05.5-x86-64 | 369 | 301 (81.6%) | 0 (0.0%) | 68 (18.4%) |
| openwrt-23.05.0-x86-64 | 369 | 301 (81.6%) | 0 (0.0%) | 68 (18.4%) |
| openwrt-23.05.5-ath79 | 366 | 293 (80.1%) | 0 (0.0%) | 73 (19.9%) |
| python-3.12-slim | 96 | 95 (99.0%) | 0 (0.0%) | 1 (1.0%) |
| ubuntu-base-22.04.5-arm64 | 104 | 102 (98.1%) | 0 (0.0%) | 2 (1.9%) |

On OpenWrt the UNVERIFIABLE entries are all generic components (BusyBox and kernel modules such as `bnx2`) that Syft lists without a file-location claim, so the rules report that they cannot be checked (C01 UNVERIFIABLE). The remaining entries are opkg packages matched against `usr/lib/opkg/status`.

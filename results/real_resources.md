# Real rootfs: time and peak memory

Declared SBOM = Syft's own SBOM of the same rootfs; 3 repeats, median time, max peak RSS. UniBOM time is `verify()` only (extraction + rules); unpack is measured separately for the OpenWrt images. Syft time includes process start-up and UniBOM time does not, so the two are not like-for-like; peak memory is the whole child process (Python interpreter and imports included). `--` = the rootfs was exported from a container, no unpack step.

| Rootfs | Files | SBOM entries | Unpack s | Unpack MiB | UniBOM verify s | UniBOM MiB | Syft s | Syft MiB |
|---|---|---|---|---|---|---|---|---|
| openwrt-23.05.5-x86-64 | 1281 | 942 | 1.10 | 232 | 0.18 | 35 | 0.93 | 211 |
| openwrt-23.05.0-x86-64 | 1279 | 942 | 0.83 | 231 | 0.18 | 35 | 0.93 | 209 |
| openwrt-23.05.5-ath79 | 1253 | 930 | 0.17 | 23 | 0.18 | 35 | 0.87 | 214 |
| python-3.12-slim | 4905 | 2755 | -- | -- | 0.74 | 44 | 1.08 | 221 |
| ubuntu-base-22.04.5-arm64 | 2615 | 2129 | -- | -- | 0.46 | 39 | 0.95 | 195 |

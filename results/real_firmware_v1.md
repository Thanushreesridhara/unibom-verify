# Real-firmware evaluation (v1); OpenWrt images, small sample, not a detection rate

Images (public, downloads.openwrt.org): openwrt-23.05.5-x86-64-generic-squashfs-rootfs.img.gz, openwrt-23.05.0-x86-64-generic-squashfs-rootfs.img.gz, openwrt-23.05.5-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin
Ground truth is independent of UniBOM: R1 has none (any alarm on Syft's own SBOM is false), R2 parses the two
`usr/lib/opkg/status` files, R3 is mutation by construction (seed 7). Values come from `scripts/real_firmware.py`.

## Unpacking

```json
{
 "x86-23.05.5": {
  "image": "openwrt-23.05.5-x86-64-generic-squashfs-rootfs.img.gz",
  "method": "gunzip+unsquashfs",
  "offset": 0,
  "entries": 1398,
  "bytes": 13483094
 },
 "x86-23.05.0": {
  "image": "openwrt-23.05.0-x86-64-generic-squashfs-rootfs.img.gz",
  "method": "gunzip+unsquashfs",
  "offset": 0,
  "entries": 1396,
  "bytes": 13413552
 },
 "ath79-23.05.5": {
  "image": "openwrt-23.05.5-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin",
  "method": "raw+unsquashfs",
  "offset": 2338624,
  "entries": 1373,
  "bytes": 15417203
 }
}
```

## R1 self-consistency (Syft SBOM vs the same rootfs)

```json
{
 "x86-23.05.5": {
  "declared_packages": 300,
  "opkg_status_packages": 150,
  "package_false_alarms_confirmed_or_review": 0,
  "package_unverifiable": 150,
  "other_findings_on_device": {
   "C07/CONFIRMED": 1
  },
  "full_syft_sbom": {
   "components": 942,
   "false_alarms_confirmed_or_review": 68,
   "unverifiable": 151,
   "by_class_status": {
    "C01/UNVERIFIABLE": 151,
    "C01/CONFIRMED": 68
   }
  }
 },
 "x86-23.05.0": {
  "declared_packages": 300,
  "opkg_status_packages": 150,
  "package_false_alarms_confirmed_or_review": 0,
  "package_unverifiable": 150,
  "other_findings_on_device": {
   "C07/CONFIRMED": 1
  },
  "full_syft_sbom": {
   "components": 942,
   "false_alarms_confirmed_or_review": 68,
   "unverifiable": 151,
   "by_class_status": {
    "C01/UNVERIFIABLE": 151,
    "C01/CONFIRMED": 68
   }
  }
 },
 "ath79-23.05.5": {
  "declared_packages": 292,
  "opkg_status_packages": 146,
  "package_false_alarms_confirmed_or_review": 0,
  "package_unverifiable": 146,
  "other_findings_on_device": {
   "C07/CONFIRMED": 1
  },
  "full_syft_sbom": {
   "components": 930,
   "false_alarms_confirmed_or_review": 73,
   "unverifiable": 147,
   "by_class_status": {
    "C01/UNVERIFIABLE": 147,
    "C01/CONFIRMED": 73
   }
  }
 }
}
```

## R2 version drift (SBOM of 23.05.0 vs 23.05.5 rootfs)

```json
{
 "truth": 81,
 "truth_by_class": {
  "C02": 79,
  "C01": 1,
  "C03": 1
 },
 "tp": 0,
 "fp": 0,
 "fn": 81,
 "precision": null,
 "recall": 0.0,
 "unverifiable": 150,
 "fn_examples": [
  [
   "C01",
   "libucode20220812"
  ],
  [
   "C02",
   "base-files"
  ],
  [
   "C02",
   "dnsmasq"
  ],
  [
   "C02",
   "dropbear"
  ],
  [
   "C02",
   "firewall4"
  ]
 ],
 "fp_examples": []
}
```

## R3 mutation of the real SBOM

```json
{
 "truth": 45,
 "tp": 0,
 "fp": 0,
 "fn": 45,
 "precision": null,
 "recall": 0.0,
 "unverifiable": 150
}
```

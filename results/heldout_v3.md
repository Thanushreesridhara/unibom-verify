# Held-out real image (non-OpenWrt): Ubuntu Base 22.04.5 arm64; single run after tag rules-frozen-v3

Reported as it came out; no rule was changed before or after. Small sample (one image), not a detection rate.

```json
{
 "image": "ubuntu-base-22.04.5-base-arm64.tar.gz",
 "sha256": "075d4abd2817a5023ab0a82f5cb314c5ec0aa64a9c0b40fd3154ca3bfdae979f",
 "rules_tag_commit": "f22058490d947c5f3a494c1a60f3e9e4b0b3292c",
 "unpack": {
  "image": "ub.tar.gz",
  "method": "tar.gz",
  "offset": 0,
  "entries": 3288,
  "bytes": 69213701
 },
 "dpkg_packages": 101,
 "h1_self_consistency": {
  "declared_packages": 101,
  "verify_s": 0.4051862649976101,
  "false_alarms_confirmed_or_review": 0,
  "unverifiable": 0,
  "examples": []
 },
 "h2_mutation": {
  "truth": 45,
  "tp": 45,
  "fp": 0,
  "fn": 0,
  "unverifiable": 0,
  "fn_examples": [],
  "fp_examples": [],
  "by_class_truth": {
   "C01": 15,
   "C03": 15,
   "C02": 15
  },
  "by_class_found": {
   "C01": 15,
   "C03": 15,
   "C02": 15
  }
 }
}
```

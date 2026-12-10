# C15 reconciliation (synthetic test split)

Device assets: 248 = 120 certificate keys + 128 configuration entries
CBOM entries: 120
C15 findings: 364 (364 TP, 0 FP, 0 FN)

248 + 120 = 368, which is 4 more than 364.
Reason: 4 device asset(s) with an RSA key below 2048 bits (test-3017:etc/ssl/device.pem, test-3030:etc/ssl/device.pem, test-3032:etc/ssl/device.pem, test-3053:etc/ssl/device.pem) is reported as C06 and not repeated as C15.
So: (248 - 4) + 120 = 244 + 120 = 364.

## Checks

- ok: device assets = certificate keys + configuration entries
- ok: RSA < 2048 assets = C06 certificate findings in the same run
- ok: C15 findings = (device assets - RSA < 2048) + CBOM entries

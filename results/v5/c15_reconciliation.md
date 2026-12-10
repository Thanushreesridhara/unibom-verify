# C15 reconciliation (synthetic test split)

Device assets: 251 = 123 certificate keys + 128 configuration entries
CBOM entries: 117
C15 findings: 365 (362 TP, 3 FP, 0 FN)

251 + 117 = 368, which is 3 more than 365.
Reason: 3 device asset(s) with an RSA key below 2048 bits (test-4012:etc/ssl/device.pem, test-4044:etc/ssl/device.pem, test-4051:etc/ssl/device.pem) is reported as C06 and not repeated as C15.
So: (251 - 3) + 117 = 248 + 117 = 365.

## Checks

- ok: device assets = certificate keys + configuration entries
- ok: RSA < 2048 assets = C06 certificate findings in the same run
- ok: C15 findings = (device assets - RSA < 2048) + CBOM entries

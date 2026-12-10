# C15 reconciliation (synthetic test split)

Device assets: 251 = 120 certificate keys + 131 configuration entries
CBOM entries: 126
C15 findings: 376 (376 TP, 0 FP, 0 FN)

251 + 126 = 377, which is 1 more than 376.
Reason: 1 device asset(s) with an RSA key below 2048 bits (test-2042:etc/ssl/device.pem) is reported as C06 and not repeated as C15.
So: (251 - 1) + 126 = 250 + 126 = 376.

## Checks

- ok: device assets = certificate keys + configuration entries
- ok: RSA < 2048 assets = C06 certificate findings in the same run
- ok: C15 findings = (device assets - RSA < 2048) + CBOM entries

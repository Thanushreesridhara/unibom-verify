# RSA/PQC exposure readout

Quantum-vulnerable = RSA, elliptic-curve and DH public-key algorithms; migration-planning information, not a claim that they are broken today.

## Synthetic v2 test split (60 devices, synthetic)

| devices | assets found | certificate keys | config entries | declared in CBOM | undeclared | RSA < 2048 (C06) | devices_declaring_pqc |
|---|---|---|---|---|---|---|---|
| 60 | 251 | 120 | 131 | 126 | 87 | 1 | 3 |

## Real OpenWrt images (observation, no CBOM declared)

- **x86-23.05.0**: found 1 (etc/ssl/certs/ca-certificates.crt: certificate key(s) EC-256, EC-384, RSA-2048, RSA-4096 at etc/ssl/certs/ca-certificates.crt (140))
- **x86-23.05.5**: found 1 (etc/ssl/certs/ca-certificates.crt: certificate key(s) EC-256, EC-384, RSA-2048, RSA-4096 at etc/ssl/certs/ca-certificates.crt (140))
- **ath79-23.05.5**: found 1 (etc/ssl/certs/ca-certificates.crt: certificate key(s) EC-256, EC-384, RSA-2048, RSA-4096 at etc/ssl/certs/ca-certificates.crt (140))

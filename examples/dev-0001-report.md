# UniBOM verification report: examples/dev-0001

Confirmed: 3  |  Needs review: 4  |  Unverifiable: 0

## CONFIRMED (3)

| Class | Subject | Detail |
|---|---|---|
| C04 Vulnerable component (against an advisory list) | `deb:openssl` | 1.0.2u-1+deb9u3 affected by SYN-DEB-openssl (fixed in 1.1.1l) |
| C07 Expired or self-signed certificate | `etc/ssl/device.pem` | expired 2026-06-01 |
| C14 CBOM inconsistent with device evidence or with the SBOM | `cross:tls-openssl` | CBOM claims TLS 1.3 but SBOM lists openssl 1.0.2u-1+deb9u3 |

## REVIEW (4)

| Class | Subject | Detail |
|---|---|---|
| C15 Quantum-vulnerable public-key crypto (RSA / EC / DH) in use or declared; informational, for migration planning | `cbom-cert:etc/ssl/device.pem` | CBOM certificate entry for etc/ssl/device.pem (EC-256): informational; quantum-vulnerable public-key algorithm, relevant to migration planning |
| C15 Quantum-vulnerable public-key crypto (RSA / EC / DH) in use or declared; informational, for migration planning | `etc/app/tls.conf:ciphers` | ciphers at etc/app/tls.conf offers ECDHE, ECDSA, RSA: informational; quantum-vulnerable public-key algorithm, relevant to migration planning |
| C15 Quantum-vulnerable public-key crypto (RSA / EC / DH) in use or declared; informational, for migration planning | `etc/ssl/ca.pem` | certificate key(s) EC-256 at etc/ssl/ca.pem (1): informational; quantum-vulnerable public-key algorithm, relevant to migration planning |
| C15 Quantum-vulnerable public-key crypto (RSA / EC / DH) in use or declared; informational, for migration planning | `etc/ssl/device.pem` | certificate key(s) EC-256 at etc/ssl/device.pem (1): informational; quantum-vulnerable public-key algorithm, relevant to migration planning |

## RSA/PQC exposure summary

Quantum-vulnerable here means public-key algorithms (RSA, elliptic-curve, finite-field DH) that a sufficiently large
quantum computer could break. This is migration-planning information, not a claim that they are broken today.

- Public-key assets found on the device: 3 (certificate keys 2, configuration entries 1)
- Declared in the CBOM: 1
- Found on the device but not declared in the CBOM: 2
- RSA keys below 2048 bits (reported separately as C06): 0
- Post-quantum algorithm declared in the CBOM: no


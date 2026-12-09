# UniBOM verification report: examples/dev-0001

Confirmed: 3  |  Needs review: 0  |  Unverifiable: 0

## CONFIRMED (3)

| Class | Subject | Detail |
|---|---|---|
| C04 Vulnerable component (against an advisory list) | `deb:openssl` | 1.0.2u-1+deb9u3 affected by SYN-DEB-openssl (fixed in 1.1.1l) |
| C07 Expired or self-signed certificate | `etc/ssl/device.pem` | expired 2026-06-01 |
| C14 CBOM inconsistent with device evidence or with the SBOM | `cross:tls-openssl` | CBOM claims TLS 1.3 but SBOM lists openssl 1.0.2u-1+deb9u3 |


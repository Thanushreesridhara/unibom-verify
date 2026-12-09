# CBOMkit-theia as an extra baseline for C05-C07 (synthetic test split)

Image ghcr.io/cbomkit/cbomkit-theia:latest, version 1.3.0, id `sha256:97ccaa5c0dea08a324b873b9a1bbbe3e639e3fa47e8c163e9292b70faed54314`. Command per bundle: `docker run --rm --mount type=bind,source=<rootfs>,target=/scan,readonly ghcr.io/cbomkit/cbomkit-theia:latest dir /scan --spec-version 1.6`; findings come from the adapter in `scripts/theia_baseline.py` (Theia emits a CBOM, not findings).

| Tool | TP | FP | FN |
|---|---|---|---|
| UniBOM-Verify | 13 | 0 | 0 |
| B4 crypto stand-in | 13 | 0 | 0 |
| CBOMkit-theia + adapter | 8 | 60 | 5 |
| CBOMkit-theia + adapter, no self-signed rule | 3 | 0 | 10 |

Per class (theia): C05 0/0/5, C06 1/0/0, C07 7/60/0 (TP/FP/FN). The 60 FPs of the first variant are the self-signed CA certificate present in every bundle: Theia's CBOM has no CA flag, so the self-signed rule cannot exclude CAs; the second variant drops that rule.
Config-based C05 (5 findings) is missed because Theia reads OpenSSL configuration files, not the benchmark's key-value TLS config.

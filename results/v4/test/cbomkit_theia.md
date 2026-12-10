# CBOMkit-theia as an extra baseline for C05-C07 (synthetic test split)

Image ghcr.io/cbomkit/cbomkit-theia:latest, version 1.3.0, id `sha256:97ccaa5c0dea08a324b873b9a1bbbe3e639e3fa47e8c163e9292b70faed54314`. Command per bundle: `docker run --rm --mount type=bind,source=<rootfs>,target=/scan,readonly ghcr.io/cbomkit/cbomkit-theia:latest dir /scan --spec-version 1.6`; findings come from the adapter in `scripts/theia_baseline.py` (Theia emits a CBOM, not findings).

| Tool | TP | FP | FN |
|---|---|---|---|
| UniBOM-Verify | 15 | 0 | 0 |
| B4 crypto stand-in | 14 | 0 | 1 |
| CBOMkit-theia + adapter | 13 | 60 | 2 |
| CBOMkit-theia + adapter, no self-signed rule | 10 | 0 | 5 |

Per class (theia): C05 0/0/2, C06 4/0/0, C07 9/60/0 (TP/FP/FN). Dropping the self-signed rule changes the false positives from 60 to 0: Theia's CBOM has no CA flag, so that rule cannot exclude the self-signed CA certificate every bundle carries.
Theia reads OpenSSL configuration files, not the benchmark's key-value TLS config (2 config-based C05 findings in the ground truth).

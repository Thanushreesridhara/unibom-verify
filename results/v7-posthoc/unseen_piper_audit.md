# Real container images: manual audit of sampled findings

**One image the rules had not seen, run once (rules-frozen-v7). A case study, not a rate.**

One author, not blinded; the rubric (`audit_rubric.md`) was written by the tool's developer. A stratified
sample, so it says nothing about recall. C08, C15 and UNVERIFIABLE findings were not sampled.

## Per stratum

| Image | Class | Findings in stratum | Audited | TP | TP that are low-value | FP |
|---|---|---|---|---|---|---|
| piper | C05 | 2 | 2 | 2/2 | 2/2 | 0/2 |
| piper | C07 | 4 | 4 | 4/4 | 4/4 | 0/4 |

## Per class

| Class | Findings in audited strata | Audited | TP | TP that are low-value | FP |
|---|---|---|---|---|---|
| C05 | 2 | 2 | 2/2 | 2/2 | 0/2 |
| C07 | 4 | 4 | 4/4 | 4/4 | 0/4 |

## Causes

- TP piper C05 `cbom:RSA-PKCS1-1.5-SHA-1`: LOW-VALUE: from the certificate store
- TP piper C05 `cbom:SHA-1`: LOW-VALUE: from the certificate store
- TP piper C07 `etc/ssl/certs/ca-certificates.crt`: LOW-VALUE: old root certificate
- TP piper C07 `usr/lib/python3/dist-packages/pip/_vendor/certifi/cacert.pem`: LOW-VALUE: old root certificate
- TP piper C07 `usr/share/ca-certificates/mozilla/Baltimore_CyberTrust_Root.crt`: LOW-VALUE: old root certificate
- TP piper C07 `usr/share/ca-certificates/mozilla/Entrust_Root_Certification_Authority.crt`: LOW-VALUE: old root certificate

# Real container images: manual audit of sampled findings

**Post-hoc: the four images after the first round of fixes, which were derived from them.**

One author, not blinded; the rubric (`audit_rubric.md`) was written by the tool's developer. A stratified
sample, so it says nothing about recall. C08, C15 and UNVERIFIABLE findings were not sampled.

## Per stratum

| Image | Class | Findings in stratum | Audited | TP | TP that are low-value | FP |
|---|---|---|---|---|---|---|
| llamacpp | C05 | 2 | 2 | 2/2 | 2/2 | 0/2 |
| llamacpp | C09 | 1 | 1 | 1/1 | 0/1 | 0/1 |
| ollama | C03 | 1 | 1 | 1/1 | 0/1 | 0/1 |
| ollama | C05 | 2 | 2 | 2/2 | 2/2 | 0/2 |
| vllm | C01 | 10 | 10 | 1/10 | 1/10 | 9/10 |
| vllm | C05 | 2 | 2 | 2/2 | 2/2 | 0/2 |
| vllm | C07 | 5 | 5 | 5/5 | 5/5 | 0/5 |
| vllm | C12 | 6 | 6 | 1/6 | 1/6 | 5/6 |

## Per class

| Class | Findings in audited strata | Audited | TP | TP that are low-value | FP |
|---|---|---|---|---|---|
| C01 | 10 | 10 | 1/10 | 1/10 | 9/10 |
| C03 | 1 | 1 | 1/1 | 0/1 | 0/1 |
| C05 | 6 | 6 | 6/6 | 6/6 | 0/6 |
| C07 | 5 | 5 | 5/5 | 5/5 | 0/5 |
| C09 | 1 | 1 | 1/1 | 0/1 | 0/1 |
| C12 | 6 | 6 | 1/6 | 1/6 | 5/6 |

## Causes

- TP llamacpp C05 `cbom:RSA-PKCS1-1.5-SHA-1`: LOW-VALUE: from the certificate store
- TP llamacpp C05 `cbom:SHA-1`: LOW-VALUE: from the certificate store
- TP ollama C05 `cbom:RSA-PKCS1-1.5-SHA-1`: LOW-VALUE: from the certificate store
- TP ollama C05 `cbom:SHA-1`: LOW-VALUE: from the certificate store
- FP vllm C01 `any:cli`: program file is on the device but was reported as not found
- FP vllm C01 `any:cli-32`: program file is on the device but was reported as not found
- FP vllm C01 `any:cli-64`: program file is on the device but was reported as not found
- FP vllm C01 `any:cli-arm64`: program file is on the device but was reported as not found
- FP vllm C01 `any:gui`: program file is on the device but was reported as not found
- FP vllm C01 `any:gui-32`: program file is on the device but was reported as not found
- FP vllm C01 `any:gui-64`: program file is on the device but was reported as not found
- FP vllm C01 `any:gui-arm64`: program file is on the device but was reported as not found
- FP vllm C01 `any:simple launcher`: program file is on the device but was reported as not found
- TP vllm C01 `pypi:my-test-package`: LOW-VALUE: test sample package inside a library
- TP vllm C05 `cbom:RSA-PKCS1-1.5-SHA-1`: LOW-VALUE: from the certificate store
- TP vllm C05 `cbom:SHA-1`: LOW-VALUE: from the certificate store
- TP vllm C07 `etc/ssl/certs/ca-certificates.crt`: LOW-VALUE: old root certificate
- TP vllm C07 `opt/venv/lib/python3.12/site-packages/grpc/_cython/_credentials/roots.pem`: LOW-VALUE: old root certificate
- TP vllm C07 `usr/share/ca-certificates/mozilla/Baltimore_CyberTrust_Root.crt`: LOW-VALUE: old root certificate
- TP vllm C07 `usr/share/ca-certificates/mozilla/Entrust_Root_Certification_Authority.crt`: LOW-VALUE: old root certificate
- TP vllm C07 `usr/share/ca-certificates/mozilla/Security_Communication_Root_CA.crt`: LOW-VALUE: old root certificate
- FP vllm C12 `pypi:importlib-metadata`: same licence written differently
- FP vllm C12 `pypi:ninja`: same licence written differently
- FP vllm C12 `pypi:numpy`: copyright line read as the licence name
- FP vllm C12 `pypi:packaging`: same licence written differently
- FP vllm C12 `pypi:safetensors`: same licence written differently
- TP vllm C12 `pypi:typing-extensions`: LOW-VALUE: BOM gives a hash as the licence

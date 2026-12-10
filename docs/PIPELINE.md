# Using UniBOM-Verify in a pipeline

UniBOM-Verify checks what a device's SBOM, CBOM and AI-BOM **claim** against what is **on the device**. It reads
files only: nothing on the device is executed, model files are never loaded and chat templates are never rendered.

## Inputs

One directory per device (a "bundle"):

```
my-device/
  rootfs/                 the unpacked root filesystem
  bom/sbom.cdx.json       CycloneDX 1.6; any of the three may be missing, but not all
  bom/cbom.cdx.json
  bom/aibom.cdx.json
```

Optionally, an advisory list in JSON (format: `bench/advisories.json`; the entries shipped here are synthetic, IDs
start with `SYN-`).

## Outputs

`--format md` (default, for people), `--format json`, or `--format sarif` (SARIF 2.1.0, for code-scanning tools).

Every finding has a class (`docs/SPEC.md`) and a status:

| Status | Meaning | What to do | SARIF level |
|---|---|---|---|
| CONFIRMED | Deterministic evidence contradicts the BOM or shows the problem | Fix the BOM or the device | error |
| REVIEW | Heuristic or partial evidence | A person decides | warning |
| UNVERIFIABLE | The evidence cannot be read | Ask the vendor for it; do not treat as clean | note |

C15 (quantum-vulnerable public-key algorithms) is informational, for migration planning.

Exit codes: `0` no finding at or above `--fail-on`, `1` at least one, `2` the check did not run (not a bundle, no
BOM, missing advisory file, unreadable input). A gate must treat `2` as a failure.

## Running it

```bash
pip install -c requirements.txt .
unibom verify my-device --advisories bench/advisories.json
unibom verify my-device --format sarif --fail-on review > unibom.sarif
```

In a container, with no network and the bundle mounted read-only. `--user` lets the container read files that only
you can read:

```bash
docker build -t unibom-verify .
docker run --rm --network none --user "$(id -u):$(id -g)" -v "$PWD/my-device:/bundle:ro" \
  unibom-verify verify /bundle --advisories /opt/unibom/advisories.json --format sarif > unibom.sarif
```

In GitHub Actions, call the reusable workflow:

```yaml
jobs:
  bom:
    permissions: {contents: read, security-events: write}
    uses: Thanushreesridhara/unibom-verify/.github/workflows/verify-bom.yml@main
    with:
      bundle: path/to/bundle
      fail-on: confirmed
```

The workflow's shell steps have been simulated locally; it has not yet been run on GitHub.

## Who uses it how

- **Vendor, before release:** generate the BOMs as usual, point the bundle at the build's root filesystem, and fail
  the release on `confirmed`. A CONFIRMED finding means the document you are about to ship is wrong or the image is.
- **Auditor or buyer, on delivery:** unpack the delivered image into `rootfs/`, add the vendor's BOMs, and run with
  `--fail-on review`. UNVERIFIABLE findings are the list of questions to send back.

## Adding a device

1. Unpack the firmware into `my-device/rootfs/`. Tar and SquashFS images can be unpacked with
   `python -c "from unibom.unpack import unpack; unpack('image.bin', 'my-device')"`; this skips links and device
   nodes. Encrypted or unknown formats are not supported. Treat firmware as untrusted and unpack into an empty directory.
2. Put the BOMs in `my-device/bom/`.
3. Run `unibom verify my-device`.

## What the BOMs need to say

Standard CycloneDX 1.6 fields are used where they exist: `name`, `version`, `purl`, `hashes`, `licenses`,
`externalReferences`, `cryptoProperties`, `evidence.occurrences`. Packages are matched through their `purl`
(`pypi`, `deb`, `opkg`, `generic`); other ecosystems are reported as UNVERIFIABLE.

CycloneDX has no standard field for a few things, so these properties are read:

| Property | On | Meaning |
|---|---|---|
| `unibom:file` | model, certificate | Path of the file, relative to `rootfs/`. Certificates may use `evidence.occurrences` instead |
| `unibom:path` | software | Path of a binary that has no package metadata |
| `unibom:format` | model | `gguf`, `safetensors`, `onnx` or `pickle` |
| `unibom:runtime` | model | Library that loads the model |
| `unibom:size`, `unibom:architecture` | model | Checked against the file |
| `unibom:chat_template_sha256`, `unibom:tokenizer`, `unibom:file_type` | GGUF model | Checked against the file header |
| `unibom:key_bits` | certificate | Key size, checked against the certificate |

An AI-BOM from another tool needs its file paths translated to `unibom:file`; `scripts/real_images.py` has such
adapters for cdxgen and aisbom-cli.

## A rule, worked through

Rule `cross:tls-openssl` (class C14) needs two BOMs at once, which is why single-BOM validators cannot find it.
Run it on the example device:

```bash
unibom verify examples/dev-0001 --advisories bench/advisories.json
```

1. The **CBOM** declares a protocol asset: TLS, version 1.3.
2. The **SBOM** lists `openssl` version `1.0.2u-1+deb9u3`.
3. TLS 1.3 first appeared in OpenSSL 1.1.1, so the two statements cannot both be true.
4. The finding is:

```
CONFIRMED  C14  cross:tls-openssl  CBOM claims TLS 1.3 but SBOM lists openssl 1.0.2u-1+deb9u3
```

Each BOM alone is schema-valid. `--no-cross` switches this kind of rule off, which is how the paper measures what
cross-BOM checking adds.

## Adding a rule

Rules live in `unibom/verify.py`; evidence extraction in `unibom/extract.py`. A new rule needs: the evidence field,
a `Finding(class, subject, status, message)`, a unit test, and an injected fault with ground truth in
`bench/generate.py` (different values for dev and test). Develop it on the dev split only.

## Limits

Static checks only, CycloneDX only, an unpacked root filesystem is required, no TFLite or TensorRT parsing, and
opaque files are UNVERIFIABLE. Pattern checks (chat templates, external data, version strings) can be evaded: see
`results/v4/evasion.md`.

# UniBOM-Verify

Verifies SBOM, CBOM and AI-BOM (CycloneDX 1.6) claims against evidence extracted from an unpacked device filesystem,
and against each other. This early version contains the verifier (`unibom/`) and a seeded synthetic benchmark
generator (`bench/`). The benchmark is synthetic; results on it are not detection rates on real devices.

## Quick start
```bash
pip install -r requirements.txt
python -m bench.generate --out bench/data --dev 60 --test 60
python -m unibom verify bench/data/dev-0000 --advisories bench/advisories.json --ref-date 2026-12-09 --format md
```

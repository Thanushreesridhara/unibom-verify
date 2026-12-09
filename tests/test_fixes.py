"""Unit tests for the rule changes made in the pre-freeze review (synthetic, hand-built bundles)."""
import hashlib
import json
import sys
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from bench.generate import REF_DATE, keys, make_cert, pem  # noqa: E402
from unibom.verify import verify  # noqa: E402


def bom(components):
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": components}


def bundle(tmp_path, files=None, sbom=None, cbom=None, aibom=None):
    root = tmp_path / "rootfs"
    root.mkdir()
    for rel, data in (files or {}).items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data if isinstance(data, bytes) else data.encode())
    (tmp_path / "bom").mkdir()
    for name, comps in (("sbom", sbom), ("cbom", cbom), ("aibom", aibom)):
        if comps is not None:
            (tmp_path / "bom" / f"{name}.cdx.json").write_text(json.dumps(bom(comps)))
    return tmp_path


def found(tmp_path, **kw):
    return {f.key(): f for f in verify(bundle(tmp_path, **kw), None, REF_DATE).findings}


def prop(**kv):
    return [{"name": k, "value": v} for k, v in kv.items()]


def test_cipher_exclusions_are_not_deprecated_usage(tmp_path):
    f = found(tmp_path, files={"etc/app/tls.conf": "ciphers = HIGH:!aNULL:!MD5:!RC4\n"})
    assert not [k for k in f if k[0] == "C05"]


def test_cipher_string_enabling_md5_is_still_flagged(tmp_path):
    f = found(tmp_path, files={"etc/app/tls.conf": "ciphers = HIGH:MD5\n"})
    assert ("C05", "etc/app/tls.conf:ciphers") in f


def _sha1_cert_evidence(monkeypatch, ca):
    """This OpenSSL build refuses to sign with SHA-1, so inject the certificate evidence directly."""
    import unibom.verify as V
    from unibom.extract import CertEv, Evidence
    ev = Evidence(certs=[CertEv("etc/ssl/c.pem", "CN=x", "CN=x", ca, True, REF_DATE + timedelta(days=900),
                                "RSA", 2048, "sha1")])
    monkeypatch.setattr(V, "scan", lambda root: ev)


def test_sha1_on_ca_trust_anchor_not_flagged(tmp_path, monkeypatch):
    _sha1_cert_evidence(monkeypatch, ca=True)
    assert not [k for k in found(tmp_path) if k[0] == "C05"]


def test_sha1_on_end_entity_flagged(tmp_path, monkeypatch):
    _sha1_cert_evidence(monkeypatch, ca=False)
    assert ("C05", "etc/ssl/c.pem:signature") in found(tmp_path)


def _pkg_files(lic):
    return {"usr/lib/python3/dist-packages/foo-1.0.dist-info/METADATA":
            f"Metadata-Version: 2.1\nName: foo\nVersion: 1.0\nLicense-Expression: {lic}\n"}


def _sbom_foo(lic):
    return [{"type": "library", "name": "foo", "version": "1.0", "purl": "pkg:pypi/foo@1.0",
             "licenses": [{"expression": lic}]}]


def test_licence_expression_with_matching_alternative_ok(tmp_path):
    f = found(tmp_path, files=_pkg_files("Apache-2.0"), sbom=_sbom_foo("MIT OR Apache-2.0"))
    assert not [k for k in f if k[0] == "C12"]


def test_licence_expression_with_no_match_flagged(tmp_path):
    f = found(tmp_path, files=_pkg_files("BSD-3-Clause"), sbom=_sbom_foo("MIT OR Apache-2.0"))
    assert ("C12", "pypi:foo") in f


def test_declared_certificate_missing_from_device(tmp_path):
    cb = [{"type": "cryptographic-asset", "name": "c", "cryptoProperties": {"assetType": "certificate"},
           "properties": prop(**{"unibom:file": "etc/ssl/gone.pem"})}]
    f = found(tmp_path, cbom=cb)
    assert f[("C14", "declared-cert-missing:etc/ssl/gone.pem")].status == "CONFIRMED"


def test_undeclared_unparsed_model_is_review(tmp_path):
    f = found(tmp_path, files={"opt/models/blob.enc": b"\x00\x01garbage"}, aibom=[])
    assert f[("C03", "opt/models/blob.enc")].status == "REVIEW"


def test_undeclared_parsed_model_is_confirmed(tmp_path):
    header = b"{}"
    st = len(header).to_bytes(8, "little") + header
    f = found(tmp_path, files={"opt/models/m.safetensors": st}, aibom=[])
    assert f[("C03", "opt/models/m.safetensors")].status == "CONFIRMED"


def _model(runtime):
    header = b"{}"
    data = len(header).to_bytes(8, "little") + header
    comp = {"type": "machine-learning-model", "name": "m", "version": "1", "licenses": [{"license": {"id": "MIT"}}],
            "hashes": [{"alg": "SHA-256", "content": hashlib.sha256(data).hexdigest()}],
            "externalReferences": [{"type": "website", "url": "https://example.invalid/m"}],
            "properties": prop(**{"unibom:file": "opt/models/m.safetensors", "unibom:format": "safetensors",
                                  "unibom:size": str(len(data)), "unibom:runtime": runtime})}
    return {"opt/models/m.safetensors": data}, [comp]


def test_unknown_runtime_is_review_not_confirmed(tmp_path):
    files, ai = _model("tensorrt")
    f = found(tmp_path, files=files, aibom=ai, sbom=[])
    assert f[("C09", "opt/models/m.safetensors")].status == "REVIEW"


def test_known_runtime_wrong_for_format_is_confirmed(tmp_path):
    files, ai = _model("onnxruntime")
    f = found(tmp_path, files=files, aibom=ai, sbom=[])
    assert f[("C09", "opt/models/m.safetensors")].status == "CONFIRMED"

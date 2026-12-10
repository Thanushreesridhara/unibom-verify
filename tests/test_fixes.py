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
    root.mkdir(exist_ok=True)
    for rel, data in (files or {}).items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data if isinstance(data, bytes) else data.encode())
    (tmp_path / "bom").mkdir(exist_ok=True)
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


# ---- C18 (PQC claim vs config; C15 in v1) / C16 / C17 benign and boundary cases -------------------------------------------------
def _kem_cbom(name="ML-KEM-768"):
    return [{"type": "cryptographic-asset", "name": name,
             "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "kem"}}}]


def test_c18_hybrid_group_in_config_is_consistent(tmp_path):
    f = found(tmp_path, files={"etc/app/tls.conf": "key_exchange = X25519MLKEM768\n"}, cbom=_kem_cbom())
    assert not [k for k in f if k[0] == "C18"]


def test_c18_no_pqc_claim_means_no_finding(tmp_path):
    f = found(tmp_path, files={"etc/app/tls.conf": "key_exchange = x25519\n"}, cbom=[])
    assert not [k for k in f if k[0] == "C18"]


def test_c18_classical_only_config_flagged(tmp_path):
    f = found(tmp_path, files={"etc/app/tls.conf": "key_exchange = x25519\n"}, cbom=_kem_cbom("Kyber768"))
    assert f[("C18", "etc/app/tls.conf:key_exchange")].status == "CONFIRMED"


def test_c16_gguf_magic_in_unnamed_file(tmp_path):
    f = found(tmp_path, files={"opt/app/blob.dat": b"GGUF" + bytes(64)}, aibom=[])
    assert ("C16", "opt/app/blob.dat") in f


def test_c16_ordinary_binary_not_flagged(tmp_path):
    f = found(tmp_path, files={"opt/app/blob.dat": b"\x7fELF" + bytes(range(256))}, aibom=[])
    assert not [k for k in f if k[0] in {"C03", "C16"}]


def test_c17_matching_claims_are_clean(tmp_path):
    import bench.generate as g
    from bench.generate import write_model
    extra = {"tmpl": g.TEMPLATES[0], "tok": "llama", "ftype": 1}
    p = tmp_path / "rootfs" / "opt/models/m.gguf"
    write_model(p, "gguf", "m", "mit", "llama", extra=extra)
    data = p.read_bytes()
    comp = {"type": "machine-learning-model", "name": "m", "version": "1", "licenses": [{"license": {"id": "MIT"}}],
            "hashes": [{"alg": "SHA-256", "content": hashlib.sha256(data).hexdigest()}],
            "externalReferences": [{"type": "website", "url": "https://example.invalid/m"}],
            "properties": prop(**{"unibom:file": "opt/models/m.gguf", "unibom:format": "gguf", "unibom:size": str(len(data)),
                                  "unibom:runtime": "llama-cpp-python",
                                  "unibom:chat_template_sha256": hashlib.sha256(extra["tmpl"].encode()).hexdigest(),
                                  "unibom:tokenizer": "llama", "unibom:file_type": "1"})}
    sbom = [{"type": "library", "name": "llama-cpp-python", "version": "1", "purl": "pkg:pypi/llama-cpp-python@1"}]
    f = found(tmp_path, files={}, aibom=[comp], sbom=sbom)
    assert not [k for k in f if k[0] == "C17"]
    comp["properties"] = prop(**{**{p_["name"]: p_["value"] for p_ in comp["properties"]}, "unibom:tokenizer": "gpt2"})
    (tmp_path / "bom" / "aibom.cdx.json").write_text(json.dumps(bom([comp])))
    got = {x.key() for x in verify(tmp_path, None, REF_DATE).findings}
    assert ("C17", "opt/models/m.gguf:tokenizer") in got


# ---- v2: C15 quantum-vulnerable public-key crypto (informational, REVIEW) ----------------------
def _c15(f):
    return {k: v for k, v in f.items() if k[0] == "C15"}


def test_c15_config_tokens_reported_with_review_status(tmp_path):
    f = _c15(found(tmp_path, files={"etc/app/tls.conf": "ciphers = ECDHE-RSA-AES128-GCM-SHA256\n"}))
    v = f[("C15", "etc/app/tls.conf:ciphers")]
    assert v.status == "REVIEW" and "migration planning" in v.message and "ECDHE" in v.message


def test_c15_config_without_public_key_tokens_is_silent(tmp_path):
    assert not _c15(found(tmp_path, files={"etc/app/tls.conf": "ciphers = AES128-SHA\n"}))


def test_c15_dh_params_size_in_message(tmp_path):
    f = _c15(found(tmp_path, files={"etc/app/tls.conf": "dh_params = DH-3072\n"}))
    assert "3072" in f[("C15", "etc/app/tls.conf:dh_params")].message


def test_c15_cbom_algorithm_entry_flagged(tmp_path):
    cb = [{"type": "cryptographic-asset", "name": "RSA-3072",
           "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "signature"}}}]
    assert _c15(found(tmp_path, cbom=cb))[("C15", "cbom:RSA-3072")].status == "REVIEW"


def test_c15_pqc_cbom_entry_not_flagged(tmp_path):
    f = _c15(found(tmp_path, cbom=_kem_cbom("ML-KEM-768")))
    assert not f


def test_c15_rsa_below_2048_is_c06_not_c15(tmp_path):
    k = keys()["rsa1024"][0]
    cert = make_cert("d", "UniBOM Bench CA", k.public_key(), keys()["ca"], REF_DATE - timedelta(days=5),
                     REF_DATE + timedelta(days=400), False)
    f = found(tmp_path, files={"etc/ssl/device.pem": pem(cert)})
    assert ("C06", "etc/ssl/device.pem") in f and ("C15", "etc/ssl/device.pem") not in f
    assert f[("C06", "etc/ssl/device.pem")].status == "CONFIRMED"


def test_c15_ec_certificate_reported(tmp_path):
    k = keys()["ec"][0]
    cert = make_cert("d", "UniBOM Bench CA", k.public_key(), keys()["ca"], REF_DATE - timedelta(days=5),
                     REF_DATE + timedelta(days=400), False)
    v = _c15(found(tmp_path, files={"etc/ssl/device.pem": pem(cert)}))[("C15", "etc/ssl/device.pem")]
    assert v.status == "REVIEW" and "256" in v.message


def test_pqc_summary_counts_and_wording(tmp_path):
    b = bundle(tmp_path, files={"etc/app/tls.conf": "key_exchange = ECDHE-RSA\n"}, cbom=[])
    r = verify(b, None, REF_DATE)
    assert r.pqc["assets_found_total"] >= 1 and r.pqc["pqc_declared"] is False
    assert r.pqc["undeclared"] >= 1
    md = r.to_markdown() if hasattr(r, "to_markdown") else ""
    assert "RSA/PQC exposure summary" in md and "not a claim that they are broken" in md


def test_pqc_summary_detects_declared_pqc(tmp_path):
    r = verify(bundle(tmp_path, cbom=_kem_cbom("ML-KEM-768")), None, REF_DATE)
    assert r.pqc["pqc_declared"] is True


# ---- v2: opkg and generic components ------------------------------------------------------------
OPKG = "Package: busybox\nVersion: 1.36.1-1\nStatus: install user installed\nArchitecture: mips\n\n"


def _sbom_pkg(name, version, eco):
    return {"type": "library", "name": name, "version": version, "purl": f"pkg:{eco}/{name}@{version}"}


def test_opkg_package_present_and_matching(tmp_path):
    f = found(tmp_path, files={"usr/lib/opkg/status": OPKG}, sbom=[_sbom_pkg("busybox", "1.36.1-1", "opkg")])
    assert not [k for k in f if k[0] in ("C01", "C04")]


def test_opkg_undeclared_package_reported(tmp_path):
    f = found(tmp_path, files={"usr/lib/opkg/status": OPKG}, sbom=[])
    assert ("C03", "opkg:busybox") in f


def test_generic_component_without_path_is_unverifiable_not_confirmed(tmp_path):
    f = found(tmp_path, sbom=[{"type": "library", "name": "vendorlib", "version": "1.0"}])
    c01 = [v for k, v in f.items() if k[0] == "C01"]
    assert c01 and all(v.status == "UNVERIFIABLE" for v in c01)


# ---- v2: VEX export ----------------------------------------------------------------------------
def test_vex_export_validates_and_lists_c04(tmp_path):
    from cyclonedx.schema import SchemaVersion
    from cyclonedx.validation.json import JsonStrictValidator
    from unibom.vex import dumps
    files = {"var/lib/dpkg/status": "Package: openssl\nStatus: install ok installed\nVersion: 1.0.2k-1\nArchitecture: amd64\n\n"}
    b = bundle(tmp_path, files=files, sbom=[_sbom_pkg("openssl", "1.0.2k-1", "deb")])
    adv = [{"id": "SYN-DEB-openssl", "ecosystem": "deb", "name": "openssl", "introduced": "0", "fixed": "1.1.1l"}]
    rep = verify(b, adv, REF_DATE)
    doc = dumps(rep)
    assert JsonStrictValidator(SchemaVersion.V1_6).validate_str(doc) is None
    v = json.loads(doc)["vulnerabilities"]
    assert v and v[0]["id"] == "SYN-DEB-openssl" and v[0]["analysis"]["state"] == "in_triage"


# ---- v2: shadow model sniffing for pickle and ONNX ---------------------------------------------
_OTHER = [{"type": "machine-learning-model", "name": "other", "version": "1"}]


def test_shadow_pickle_unlisted_import_is_c16_and_c13_review(tmp_path):
    f = found(tmp_path, files={"opt/app/cache.dat": b"\x80\x02cpip\nmain\n)R."}, aibom=_OTHER)
    assert f[("C16", "opt/app/cache.dat")].status == "REVIEW"      # pickle is also used for caches
    assert f[("C13", "opt/app/cache.dat")].status == "REVIEW"


def test_shadow_pickle_dangerous_import_is_c13_confirmed(tmp_path):
    f = found(tmp_path, files={"opt/app/cache.dat": b"\x80\x02cos\nsystem\n)R."}, aibom=_OTHER)
    assert f[("C13", "opt/app/cache.dat")].status == "CONFIRMED"


def test_shadow_onnx_detected_by_content(tmp_path):
    import onnx
    from onnx import TensorProto, helper
    g = helper.make_graph([helper.make_node("Identity", ["x"], ["y"])], "g",
                          [helper.make_tensor_value_info("x", TensorProto.FLOAT, [1])],
                          [helper.make_tensor_value_info("y", TensorProto.FLOAT, [1])])
    m = helper.make_model(g)
    path = tmp_path / "m.onnx"; onnx.save(m, str(path))
    sub = tmp_path / "b"; sub.mkdir()
    f = found(sub, files={"opt/app/blob.dat": path.read_bytes()}, aibom=_OTHER)
    assert ("C16", "opt/app/blob.dat") in f

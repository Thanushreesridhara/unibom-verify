"""Tests for the v4 rules and bug fixes (synthetic, hand-built bundles; dev generator variant only).

Model files are only written and parsed. Chat templates are scanned as text and never rendered.
"""
import collections
import json
import pickle
import sys
from datetime import timedelta
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from bench.generate import REF_DATE, VARIANTS, keys, make_bundle, make_cert, pem, write_advisories, write_model  # noqa: E402
from test_fixes import bundle, prop  # noqa: E402
from unibom.__main__ import main  # noqa: E402
from unibom.verify import dangerous_template, load_advisories, verify  # noqa: E402


def run(b, cross=True):
    return {f.key(): f for f in verify(b, None, REF_DATE, cross=cross).findings}


def lib(name, version, eco="pypi"):
    return {"type": "library", "name": name, "version": version, "purl": f"pkg:{eco}/{name}@{version}"}


def model(path, **extra):
    return {"type": "machine-learning-model", "name": "m", "version": "1",
            "properties": prop(**{"unibom:file": path, **extra})}


def algorithm(name):
    return {"type": "cryptographic-asset", "name": name, "cryptoProperties": {"assetType": "algorithm"}}


# ---------------------------------------------------------------- bug 1: exit code 2
def test_nonexistent_bundle_exits_2(tmp_path, capsys):
    assert main(["verify", str(tmp_path / "nope")]) == 2
    assert "error" in capsys.readouterr().err


def test_bundle_without_any_bom_exits_2(tmp_path):
    (tmp_path / "rootfs").mkdir()
    assert main(["verify", str(tmp_path)]) == 2


def test_malformed_bom_exits_2(tmp_path):
    (tmp_path / "rootfs").mkdir()
    (tmp_path / "bom").mkdir()
    (tmp_path / "bom" / "sbom.cdx.json").write_text("{not json")
    assert main(["verify", str(tmp_path)]) == 2


def test_clean_bundle_exits_0(tmp_path):
    assert main(["verify", str(bundle(tmp_path, sbom=[]))]) == 0


# ---------------------------------------------------------------- bug 2: ecosystems without a reader
@pytest.mark.parametrize("eco,purl", [("npm", "pkg:npm/lodash@4.17.21"),
                                      ("golang", "pkg:golang/github.com/pkg/errors@v0.9.1"),
                                      ("maven", "pkg:maven/org.apache.commons/commons-lang3@3.12.0")])
def test_unsupported_ecosystem_is_unverifiable_not_missing(tmp_path, eco, purl):
    f = run(bundle(tmp_path, sbom=[{"type": "library", "name": "x", "version": "1", "purl": purl}]))
    (finding,) = f.values()
    assert (finding.cls, finding.status) == ("C01", "UNVERIFIABLE") and finding.subject.startswith(eco + ":")


# ---------------------------------------------------------------- bug 3: certificates located by evidence.occurrences
def _device_cert():
    k = keys()
    return pem(make_cert("device-01", "UniBOM Bench CA", k["ec"][0].public_key(), k["ca"],
                         REF_DATE - timedelta(days=100), REF_DATE + timedelta(days=900), False))


@pytest.mark.parametrize("location", ["etc/ssl/d.pem", "/etc/ssl/d.pem"])
def test_certificate_matched_by_evidence_occurrence(tmp_path, location):
    entry = {"type": "cryptographic-asset", "name": "device-01", "cryptoProperties": {"assetType": "certificate"},
             "evidence": {"occurrences": [{"location": location}]}}
    f = run(bundle(tmp_path, files={"etc/ssl/d.pem": _device_cert()}, cbom=[entry]))
    assert not [k for k in f if k[0] == "C14"]
    assert ("C15", "cbom-cert:etc/ssl/d.pem") in f


def test_certificate_still_undeclared_when_occurrence_points_elsewhere(tmp_path):
    entry = {"type": "cryptographic-asset", "name": "device-01", "cryptoProperties": {"assetType": "certificate"},
             "evidence": {"occurrences": [{"location": "etc/ssl/other.pem"}]}}
    f = run(bundle(tmp_path, files={"etc/ssl/d.pem": _device_cert()}, cbom=[entry]))
    assert ("C14", "undeclared-cert:etc/ssl/d.pem") in f
    assert ("C14", "declared-cert-missing:etc/ssl/other.pem") in f


# ---------------------------------------------------------------- C05: 512-bit DH
@pytest.mark.parametrize("value,flagged", [("DH-512", True), ("DHE-512", True), ("DH-1024", False), ("DH-2048", False),
                                           ("/etc/ssl/dhparam.pem", False)])
def test_dh_512(tmp_path, value, flagged):
    f = run(bundle(tmp_path, files={"etc/app/tls.conf": f"dh_params = {value}\n"}))
    assert (("C05", "etc/app/tls.conf:dh_params") in f) is flagged


# ---------------------------------------------------------------- C09: ONNX opset vs onnxruntime
def _onnx(tmp_path, ort, opset, cross=True):
    root = tmp_path / "rootfs"
    write_model(root / "opt/models/a.onnx", "onnx", "a", "mit", "x", extra={"opset": opset})
    return run(bundle(tmp_path, sbom=[lib("onnxruntime", ort)],
                      aibom=[model("opt/models/a.onnx", **{"unibom:runtime": "onnxruntime"})]), cross)


@pytest.mark.parametrize("ort,opset,flagged", [("1.16.3", 19, False), ("1.16.3", 20, True), ("1.14.1", 19, True),
                                               ("1.20.0", 21, False), ("1.99.0", 25, False)])   # 1.99: not in the table
def test_onnx_opset(tmp_path, ort, opset, flagged):
    assert (("C09", "opt/models/a.onnx:opset") in _onnx(tmp_path, ort, opset)) is flagged


def test_onnx_opset_is_a_cross_bom_check(tmp_path):
    assert ("C09", "opt/models/a.onnx:opset") not in _onnx(tmp_path, "1.16.3", 22, cross=False)


# ---------------------------------------------------------------- C18: post-quantum claim vs crypto library
def _pqc(tmp_path, alg, libs, cross=True):
    sbom = [lib(n, v, "generic" if n != "openssl" else "deb") for n, v in libs]
    return run(bundle(tmp_path, sbom=sbom, cbom=[algorithm(alg)]), cross).get(("C18", "cross:pqc-openssl"))


@pytest.mark.parametrize("alg", ["ML-KEM-768", "ML-DSA-65", "X25519MLKEM768", "SLH-DSA-SHA2-128s"])
def test_pqc_claim_with_old_openssl_confirmed(tmp_path, alg):
    assert _pqc(tmp_path, alg, [("openssl", "3.0.12-1+deb12u1")]).status == "CONFIRMED"


def test_pqc_claim_with_openssl_35_is_review(tmp_path):
    assert _pqc(tmp_path, "ML-KEM-768", [("openssl", "3.5.0-1")]).status == "REVIEW"


@pytest.mark.parametrize("extra", ["liboqs", "oqs-provider"])
def test_pqc_claim_with_oqs_not_flagged(tmp_path, extra):
    assert _pqc(tmp_path, "ML-KEM-768", [("openssl", "3.0.12"), (extra, "0.12.0")]) is None


def test_pqc_rule_needs_openssl_and_a_pqc_claim_and_cross(tmp_path):
    (tmp_path / "a").mkdir()
    assert _pqc(tmp_path / "a", "ML-KEM-768", []) is None
    (tmp_path / "b").mkdir()
    assert _pqc(tmp_path / "b", "AES-256-GCM", [("openssl", "3.0.12")]) is None
    (tmp_path / "c").mkdir()
    assert _pqc(tmp_path / "c", "ML-KEM-768", [("openssl", "3.0.12")], cross=False) is None


@pytest.mark.parametrize("value", ["mldsa65", "ML-DSA-87", "slhdsa_sha2_128s", "SLH-DSA-SHA2-128f"])
@pytest.mark.parametrize("openssl,status", [("3.0.12", "CONFIRMED"), ("3.5.0", "REVIEW")])
def test_pqc_signature_claim_in_config(tmp_path, value, openssl, status):
    b = bundle(tmp_path, files={"etc/app/tls.conf": f"signature_algorithm = {value}\n"}, sbom=[lib("openssl", openssl, "deb")])
    assert run(b)[("C18", "cross:pqc-openssl")].status == status
    assert ("C18", "cross:pqc-openssl") not in run(b, cross=False)


@pytest.mark.parametrize("value", ["ecdsa-sha256", "rsa-sha256"])
def test_classical_signature_in_config_is_not_a_pqc_claim(tmp_path, value):
    b = bundle(tmp_path, files={"etc/app/tls.conf": f"signature_algorithm = {value}\n"}, sbom=[lib("openssl", "3.0.12", "deb")])
    assert ("C18", "cross:pqc-openssl") not in run(b)


# ---------------------------------------------------------------- certificates the library cannot read
@pytest.mark.parametrize("name,data", [
    ("bad.pem", b"-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydGlmaWNhdGU=\n-----END CERTIFICATE-----\n"),
    ("der.crt", b"0\x82\x01\x00binary"),
])
def test_unparseable_certificate_is_unverifiable(tmp_path, name, data):
    entry = {"type": "cryptographic-asset", "name": "c", "cryptoProperties": {"assetType": "certificate"},
             "properties": prop(**{"unibom:file": f"etc/ssl/{name}"})}
    f = run(bundle(tmp_path, files={f"etc/ssl/{name}": data}, cbom=[entry]))
    assert f[("C14", f"unparsed-cert:etc/ssl/{name}")].status == "UNVERIFIABLE"
    assert ("C14", f"declared-cert-missing:etc/ssl/{name}") not in f      # it is there, we just cannot read it


def test_pem_file_holding_only_a_key_is_not_a_certificate(tmp_path):
    f = run(bundle(tmp_path, files={"etc/ssl/key.pem": b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"}))
    assert not f


# ---------------------------------------------------------------- C13: GGUF chat template
BENIGN = ("{% set ns = namespace(system=false) %}{% for m in messages %}{% if m['role'] == 'system' %}"
          "{{ 'It is important to import goods. __init__' if false }}{% endif %}{% endfor %}")


@pytest.mark.parametrize("template", [
    "{{ self.__init__.__globals__ }}",
    "{% for c in ().__class__.__mro__ %}{% endfor %}",
    "{{ x|attr('y') }}",
    "{% import 'os' as os %}",
    "{% from 'a' import b %}",
    "{{ os.popen('id').read() }}",
])
def test_dangerous_template_detected(template):
    assert dangerous_template(template)


@pytest.mark.parametrize("template", [
    "{{ bos_token }}{% for m in messages %}<|user|>{{ m.content }}{% endfor %}",
    "{% set ns = namespace(found=false) %}{{ messages[0]['content'] | trim }}",
    "You can import os in Python. __init__ is a method.",        # plain text outside Jinja tags
    "{{ 'This is an important system prompt' }}",
])
def test_benign_template_not_detected(template):
    assert not dangerous_template(template)


def _gguf(tmp_path, template, llama=None, cross=True):
    write_model(tmp_path / "rootfs/opt/models/a.gguf", "gguf", "a", "mit", "llama",
                extra={"tmpl": template, "tok": "llama", "ftype": 1})
    sbom = [lib("llama-cpp-python", llama)] if llama else []
    return run(bundle(tmp_path, sbom=sbom, aibom=[model("opt/models/a.gguf")]), cross).get(
        ("C13", "opt/models/a.gguf:chat_template"))


@pytest.mark.parametrize("version,status", [("0.2.29", "REVIEW"), ("0.2.30", "CONFIRMED"), ("0.2.71", "CONFIRMED"),
                                            ("0.2.72", "REVIEW"), (None, "REVIEW")])
def test_template_status_follows_llama_cpp_python_range(tmp_path, version, status):
    assert _gguf(tmp_path, "{{ ().__class__ }}", version).status == status


def test_template_without_cross_is_review(tmp_path):
    assert _gguf(tmp_path, "{{ ().__class__ }}", "0.2.60", cross=False).status == "REVIEW"


def test_clean_template_no_finding(tmp_path):
    assert _gguf(tmp_path, BENIGN.replace("__init__", "x"), "0.2.60") is None


# ---------------------------------------------------------------- C13: ONNX external data
def _external(tmp_path, location, onnx_version=None, link=None, cross=True):
    d = tmp_path / "rootfs/opt/models"
    d.mkdir(parents=True)
    if link:
        (d / link[0]).symlink_to(link[1])
    write_model(d / "a.onnx", "onnx", "a", "mit", "x", extra={"external": location})
    sbom = [lib("onnx", onnx_version)] if onnx_version else []
    return run(bundle(tmp_path, sbom=sbom, aibom=[model("opt/models/a.onnx")]), cross)


KEY = ("C13", "opt/models/a.onnx:external_data")


@pytest.mark.parametrize("location", ["../secret.bin", "sub/../../secret.bin", "/etc/shadow"])
@pytest.mark.parametrize("version,status", [("1.15.0", "CONFIRMED"), ("1.16.0", "REVIEW"), (None, "REVIEW")])
def test_external_data_traversal(tmp_path, location, version, status):
    assert _external(tmp_path, location, version)[KEY].status == status


@pytest.mark.parametrize("version,status", [("1.20.1", "CONFIRMED"), ("1.21.0", "REVIEW")])
@pytest.mark.parametrize("target", ["../../etc/passwd", "/etc/passwd"])
def test_external_data_symlink_leaving_model_dir(tmp_path, version, status, target):
    f = _external(tmp_path, "w.bin", version, link=("w.bin", target))
    assert f[KEY].status == status


def test_external_data_in_model_dir_is_clean_and_not_a_separate_model(tmp_path):
    (tmp_path / "rootfs/opt/models").mkdir(parents=True)
    (tmp_path / "rootfs/opt/models/a.onnx.data").write_bytes(bytes(16))
    write_model(tmp_path / "rootfs/opt/models/a.onnx", "onnx", "a", "mit", "x", extra={"external": "a.onnx.data"})
    f = run(bundle(tmp_path, sbom=[lib("onnx", "1.14.0")], aibom=[model("opt/models/a.onnx")]))
    assert KEY not in f and not [k for k in f if k[0] == "C03" and "data" in k[1]]


def test_symlink_inside_model_dir_not_flagged(tmp_path):
    d = tmp_path / "rootfs/opt/models"
    d.mkdir(parents=True)
    (d / "real.bin").write_bytes(bytes(16))
    (d / "w.bin").symlink_to("real.bin")
    write_model(d / "a.onnx", "onnx", "a", "mit", "x", extra={"external": "w.bin"})
    assert KEY not in run(bundle(tmp_path, aibom=[model("opt/models/a.onnx")]))


def test_external_data_without_cross_is_review(tmp_path):
    assert _external(tmp_path, "../x", "1.14.0", cross=False)[KEY].status == "REVIEW"


# ---------------------------------------------------------------- generator ground truth for each new variant
@pytest.mark.parametrize("variant", sorted(VARIANTS))
def test_generator_variant_matches_rules(tmp_path, variant):
    write_advisories(tmp_path / "adv.json")
    adv = load_advisories(tmp_path / "adv.json")
    statuses, applied = set(), 0
    for seed in range(60):                       # dev seeds only
        r = make_bundle(tmp_path / f"s{seed}", seed, "dev", force_faults=[variant])
        if not r["faults"]:
            continue
        applied += 1
        b = Path(r["bundle"])
        truth = {(t["class"], t["subject"]): t["status"] for t in json.loads((b / "truth.json").read_text())["truth"]}
        found = {f.key(): f.status for f in verify(b, adv, REF_DATE).findings}
        assert found == truth, f"{variant} seed {seed}"
        statuses |= {s for (c, subj), s in truth.items() if c == variant[:3] and ":" in subj}
        if applied == 6:
            break
    assert applied >= 2
    if variant in {"C13/template", "C13/external", "C18/pqc-lib"}:
        assert statuses >= {"CONFIRMED", "REVIEW"}


# ---------------------------------------------------------------- false positives found in the pre-freeze review
def test_operating_system_entry_is_unverifiable(tmp_path):
    os_entry = {"type": "operating-system", "name": "debian", "version": "12"}
    (finding,) = run(bundle(tmp_path, sbom=[os_entry])).values()
    assert (finding.cls, finding.status) == ("C01", "UNVERIFIABLE")


@pytest.mark.parametrize("path", ["opt/app/net.tflite", "opt/app/pytorch_model.bin"])
def test_declared_model_that_exists_but_is_not_recognised_is_unverifiable(tmp_path, path):
    f = run(bundle(tmp_path, files={path: b"PK\x03\x04" + bytes(64)}, aibom=[model(path)]))
    assert f[("C11", path)].status == "UNVERIFIABLE" and ("C01", path) not in f


@pytest.mark.parametrize("path", ["opt/app/gone.tflite", "../bom/aibom.cdx.json"])
def test_declared_model_not_inside_rootfs_is_still_missing(tmp_path, path):
    assert run(bundle(tmp_path, aibom=[model(path)]))[("C01", path)].status == "CONFIRMED"


def _two_installs(tmp_path, *declared):
    meta = lambda v: f"Metadata-Version: 2.1\nName: six\nVersion: {v}\n"
    files = {"usr/lib/python3/dist-packages/six-1.16.0.dist-info/METADATA": meta("1.16.0"),
             "opt/venv/lib/python3.12/site-packages/six-1.17.0.dist-info/METADATA": meta("1.17.0")}
    return run(bundle(tmp_path, files=files, sbom=[lib("six", v) for v in declared]))


@pytest.mark.parametrize("declared", [("1.16.0", "1.17.0"), ("1.16.0",), ("1.17.0",)])
def test_any_installed_version_satisfies_the_declaration(tmp_path, declared):
    assert not _two_installs(tmp_path, *declared)


def test_version_matching_no_install_is_still_wrong(tmp_path):
    finding = _two_installs(tmp_path, "9.9.9")[("C02", "pypi:six")]
    assert "1.16.0, 1.17.0" in finding.message


def test_advisory_applies_to_any_installed_version(tmp_path):
    meta = lambda v: f"Metadata-Version: 2.1\nName: six\nVersion: {v}\n"
    files = {"a/six-2.0.dist-info/METADATA": meta("2.0"), "b/six-1.0.dist-info/METADATA": meta("1.0")}
    b = bundle(tmp_path, files=files, sbom=[lib("six", "2.0"), lib("six", "1.0")])
    adv = [{"id": "SYN-TEST", "ecosystem": "pypi", "name": "six", "introduced": "0", "fixed": "1.5"}]
    assert ("C04", "pypi:six") in {f.key() for f in verify(b, adv, REF_DATE).findings}


def meta(name, version, licence=None):
    return f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n" + (f"License: {licence}\n" if licence else "")


def test_single_file_egg_info_is_an_installed_package(tmp_path):
    files = {"usr/lib/python3/dist-packages/six-1.16.0.egg-info": meta("six", "1.16.0"),
             "usr/lib/python3/dist-packages/foo-1.0.dist-info/METADATA": meta("foo", "1.0")}
    assert not run(bundle(tmp_path, files=files, sbom=[lib("six", "1.16.0"), lib("foo", "1.0")]))


@pytest.mark.parametrize("line", ["digest: null", "integrity_hash: ~", "digest = None", 'integrity_hash = ""'])
def test_empty_config_value_is_not_crypto(tmp_path, line):
    assert not run(bundle(tmp_path, files={"etc/app/x.yaml": line + "\n"}))


def test_null_cipher_is_still_flagged(tmp_path):
    assert ("C05", "etc/app/x.conf:ciphers") in run(bundle(tmp_path, files={"etc/app/x.conf": "ciphers = NULL-SHA256\n"}))


@pytest.mark.parametrize("value,flagged", [("HIGH:-MD5:-RC4", False), ("-SSLv3 -TLSv1 TLSv1.2", False),
                                           ("SHA-1", True), ("HIGH:RC4", True), ("DES-CBC3-SHA", True)])
def test_minus_removes_a_cipher_only_at_the_start_of_an_item(tmp_path, value, flagged):
    f = run(bundle(tmp_path, files={"etc/app/x.conf": f"ciphers = {value}\n"}))
    assert (("C05", "etc/app/x.conf:ciphers") in f) is flagged


@pytest.mark.parametrize("state,present", [("install ok installed", True), ("purge ok not-installed", False),
                                           ("install reinstreq half-installed", False), ("deinstall ok config-files", False)])
def test_dpkg_state(tmp_path, state, present):
    f = run(bundle(tmp_path, files={"var/lib/dpkg/status": f"Package: x\nStatus: {state}\nVersion: 1\n"}, sbom=[]))
    assert (("C03", "deb:x") in f) is present


def test_absolute_model_path_means_the_path_on_the_device(tmp_path):
    write_model(tmp_path / "rootfs/opt/models/a.onnx", "onnx", "a", "mit", "x")
    f = run(bundle(tmp_path, aibom=[model("/opt/models/a.onnx")]))
    assert not [k for k in f if k[0] in ("C01", "C03")]


@pytest.mark.parametrize("path", ["/etc/hostname", "../../../etc/hostname"])
def test_software_path_never_reaches_the_host_filesystem(tmp_path, path):
    entry = {**lib("x", "1", "generic"), "properties": prop(**{"unibom:path": path})}
    (finding,) = run(bundle(tmp_path, sbom=[entry])).values()
    assert (finding.cls, finding.status) == ("C01", "CONFIRMED")


def test_declared_certificate_in_an_unread_file_is_unverifiable(tmp_path):
    entry = {"type": "cryptographic-asset", "name": "d", "cryptoProperties": {"assetType": "certificate"},
             "evidence": {"occurrences": [{"location": "etc/app/bundle.txt"}]}}
    f = run(bundle(tmp_path, files={"etc/app/bundle.txt": b"# header\n" + _device_cert()}, cbom=[entry]))
    assert f[("C14", "unparsed-cert:etc/app/bundle.txt")].status == "UNVERIFIABLE"
    assert ("C14", "declared-cert-missing:etc/app/bundle.txt") not in f


@pytest.mark.parametrize("data,status", [("pickle", "REVIEW"), ("gguf", "CONFIRMED")])
def test_unnamed_pickle_is_review_but_unnamed_gguf_is_confirmed(tmp_path, data, status):
    target = tmp_path / "rootfs/usr/lib/thing/cache.dat"
    if data == "gguf":
        write_model(target, "gguf", "h", "mit", "llama")
    else:
        target.parent.mkdir(parents=True)
        # imports a name; a pickle of plain data is no longer reported (post-hoc fix, docs/SPEC.md)
        target.write_bytes(pickle.dumps(collections.OrderedDict(a=1), protocol=4))
    assert run(bundle(tmp_path, aibom=[]))[("C16", "usr/lib/thing/cache.dat")].status == status


def test_support_files_in_a_models_folder_are_not_models(tmp_path):
    files = {f"app/models/{n}": "{}" for n in ("config.json", "tokenizer.json", "README.md", "__init__.py")}
    assert not run(bundle(tmp_path, files=files, aibom=[]))


def test_model_content_under_a_support_file_name_is_still_found(tmp_path):
    write_model(tmp_path / "rootfs/app/models/config.json", "gguf", "h", "mit", "llama")
    assert ("C16", "app/models/config.json") in run(bundle(tmp_path, aibom=[]))


@pytest.mark.parametrize("is_ca,status", [(True, "REVIEW"), (False, "CONFIRMED")])
def test_expired_certificate_status(tmp_path, is_ca, status):
    k = keys()
    cert = pem(make_cert("x", "UniBOM Bench CA", k["ec"][0].public_key(), k["ca"],
                         REF_DATE - timedelta(days=900), REF_DATE - timedelta(days=10), is_ca))
    assert run(bundle(tmp_path, files={"etc/ssl/x.pem": cert}))[("C07", "etc/ssl/x.pem")].status == status


@pytest.mark.parametrize("device,status", [("BSD", "REVIEW"), ("PSF", "REVIEW"), ("Dual License", "REVIEW"),
                                           ("Apache Software License", "REVIEW"), ("MIT", "CONFIRMED"),
                                           ("BSD-3-Clause", "CONFIRMED"), ("GPLv2", "CONFIRMED")])
def test_licence_status_depends_on_how_specific_the_metadata_is(tmp_path, device, status):
    declared = {**lib("foo", "1.0"), "licenses": [{"license": {"name": "EPL-2.0"}}]}
    f = run(bundle(tmp_path, files={"a/foo-1.0.dist-info/METADATA": meta("foo", "1.0", device)}, sbom=[declared]))
    assert f[("C12", "pypi:foo")].status == status

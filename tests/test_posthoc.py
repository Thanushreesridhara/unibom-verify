"""Tests for the post-hoc false-positive fixes (docs/SPEC.md). Each also checks what must still be reported."""
import pickle

from test_fixes import bundle
from test_v4 import lib, model, run


def test_source_code_mention_is_not_a_missing_model(tmp_path):
    f = run(bundle(tmp_path, files={"opt/app/x.py": "# see org/model\n"},
                   aibom=[model("opt/app/x.py#L1"), model("opt/models/gone.gguf")]))
    assert ("C01", "opt/app/x.py#L1") not in f
    assert ("C01", "opt/models/gone.gguf") in f


def test_text_files_are_not_models_but_opaque_ones_are(tmp_path):
    f = run(bundle(tmp_path, files={"usr/lib/tcl/cp874.enc": "# Encoding file: cp874\nS\n003F 0 1\n",
                                    "opt/models/params": '{"stop": ["x"]}\n',
                                    "opt/models/secret.enc": bytes(range(256))}, aibom=[]))
    assert {k for k in f if k[0] == "C03"} == {("C03", "opt/models/secret.enc")}


def test_unnamed_pickle_counts_only_if_it_imports_something(tmp_path):
    f = run(bundle(tmp_path, files={"usr/lib/grammar.cache": pickle.dumps({"states": [1, 2]}, protocol=4),
                                    "var/data/blob.cache": pickle.dumps(print, protocol=4)}, aibom=[]))
    assert ("C16", "usr/lib/grammar.cache") not in f
    assert ("C16", "var/data/blob.cache") in f


def test_onnxruntime_library_counts_as_runtime(tmp_path):
    key = ("C09", "opt/models/a.onnx")
    from bench.generate import write_model
    write_model(tmp_path / "rootfs/opt/models/a.onnx", "onnx", "a", "mit", "x")
    assert key in run(bundle(tmp_path, aibom=[model("opt/models/a.onnx")]))
    assert key not in run(bundle(tmp_path, files={"lib/libonnxruntime.so.1.0.0": b"\x7fELF\x00"},
                                 aibom=[model("opt/models/a.onnx")]))


def _pkg(tmp_path, device, declared):
    meta = f"Name: torchaudio\nVersion: 1.0\nLicense: {device}\n"
    sbom = [{**lib("torchaudio", "1.0"), "licenses": [{"license": {"id": declared}}]}]
    return run(bundle(tmp_path, files={"lib/site-packages/torchaudio-1.0.dist-info/METADATA": meta}, sbom=sbom))


def test_unnumbered_bsd_agrees_with_a_numbered_one(tmp_path):
    assert ("C12", "pypi:torchaudio") not in _pkg(tmp_path, "BSD License", "BSD-2-Clause")


def test_bsd_still_contradicts_another_licence(tmp_path):
    assert ("C12", "pypi:torchaudio") in _pkg(tmp_path, "BSD License", "MIT")


def _loose(tmp_path, files):
    entry = {"type": "application", "name": "cli",
             "properties": [{"name": "syft:location:0:path", "value": "/opt/tool/cli.exe"}]}
    return run(bundle(tmp_path, files={"var/lib/dpkg/status": "", **files}, sbom=[entry]))


def test_loose_file_that_is_there_is_unverifiable_not_missing(tmp_path):
    assert _loose(tmp_path, {"opt/tool/cli.exe": b"MZ"})[("C01", "any:cli")].status == "UNVERIFIABLE"


def test_loose_file_that_is_gone_is_still_missing(tmp_path):
    assert _loose(tmp_path, {})[("C01", "any:cli")].status == "CONFIRMED"


def test_unnumbered_apache_agrees_with_apache_2(tmp_path):
    assert ("C12", "pypi:torchaudio") not in _pkg(tmp_path, "Apache Software License", "Apache-2.0")


def test_apache_still_contradicts_another_licence(tmp_path):
    assert ("C12", "pypi:torchaudio") in _pkg(tmp_path, "Apache Software License", "MIT")


def test_copyright_line_is_not_a_licence_name(tmp_path):
    meta = ("Name: numpy\nVersion: 1.0\nLicense: Copyright (c) 2005-2024, NumPy Developers.\n"
            "Classifier: License :: OSI Approved :: BSD License\n")
    files = {"lib/site-packages/numpy-1.0.dist-info/METADATA": meta}
    sbom = lambda x: [{**lib("numpy", "1.0"), "licenses": [{"license": {"id": x}}]}]
    assert ("C12", "pypi:numpy") not in run(bundle(tmp_path, files=files, sbom=sbom("BSD-3-Clause")))
    assert ("C12", "pypi:numpy") in run(bundle(tmp_path, files=files, sbom=sbom("MIT")))

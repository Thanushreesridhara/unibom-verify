"""Tests for the v5 rules (synthetic, hand-built bundles). Model files are only written and parsed."""
import collections
import json
import os
import pickle
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from bench.generate import REF_DATE, STRATA, STRATUM_MIN, UNCOVERED, make_stratified, write_advisories, write_model  # noqa: E402
from test_fixes import bundle  # noqa: E402
from test_v4 import lib, model, run  # noqa: E402
from unibom.verify import invisible_chars, load_advisories, verify  # noqa: E402

DATA = ("C13", "opt/models/a.onnx:external_data")
OPSET = ("C09", "opt/models/a.onnx:opset")
OPS = ("C13", "opt/models/a.onnx:custom_ops")
TMPL = ("C13", "opt/models/c.gguf:chat_template")


def onnx_bundle(tmp_path, sbom=(), runtime="onnxruntime", cross=True, **extra):
    write_model(tmp_path / "rootfs/opt/models/a.onnx", "onnx", "a", "mit", "x", extra=extra)
    return run(bundle(tmp_path, sbom=list(sbom), aibom=[model("opt/models/a.onnx", **{"unibom:runtime": runtime})]), cross)


# ---------------------------------------------------------------- C09: opset below 7
@pytest.mark.parametrize("opset,flagged", [(1, True), (6, True), (7, False), (17, False)])
@pytest.mark.parametrize("cross", [True, False])
def test_old_opset(tmp_path, opset, flagged, cross):
    f = onnx_bundle(tmp_path, [lib("onnxruntime", "1.18.0")], cross=cross, opset=opset)
    assert (OPSET in f) is flagged
    if flagged:
        assert f[OPSET].status == "REVIEW"


def test_old_opset_only_for_onnxruntime(tmp_path):
    assert OPSET not in onnx_bundle(tmp_path, runtime="tract", opset=5)


# ---------------------------------------------------------------- C13: invisible characters in chat templates
@pytest.mark.parametrize("char", ["​", "‮", "﻿", "\U000e0041", "\x00", "\x1b"])
def test_invisible_characters_found(char):
    assert invisible_chars(f"{{{{ content }}}}{char}") == [f"U+{ord(char):04X}"]


def test_ordinary_whitespace_and_non_ascii_not_flagged():
    assert invisible_chars("<|user|>\n\t{{ content }}\r\n ä ▁ ｜") == []


def _gguf(tmp_path, template, llama=None, cross=True):
    write_model(tmp_path / "rootfs/opt/models/c.gguf", "gguf", "c", "mit", "llama",
                extra={"tmpl": template, "tok": "llama", "ftype": 1})
    sbom = [lib("llama-cpp-python", llama)] if llama else []
    return run(bundle(tmp_path, sbom=sbom, aibom=[model("opt/models/c.gguf")]), cross)


@pytest.mark.parametrize("llama", [None, "0.2.60"])
def test_invisible_character_alone_is_review_even_with_affected_runtime(tmp_path, llama):
    assert _gguf(tmp_path, "{{ content }}​", llama)[TMPL].status == "REVIEW"


def test_invisible_character_does_not_weaken_a_confirmed_template(tmp_path):
    f = _gguf(tmp_path, "{{ x.__class__ }}​", "0.2.60")[TMPL]
    assert f.status == "CONFIRMED" and "U+200B" in f.message


# ---------------------------------------------------------------- C13: hardlinked external data
def _hardlinked(tmp_path, onnx_version=None, cross=True):
    d = tmp_path / "rootfs/opt/models"
    d.mkdir(parents=True)
    (tmp_path / "rootfs/other").write_bytes(bytes(16))
    os.link(tmp_path / "rootfs/other", d / "w.data")
    return onnx_bundle(tmp_path, [lib("onnx", onnx_version)] if onnx_version else [], cross=cross, external="w.data")


@pytest.mark.parametrize("version,cited", [("1.20.1", True), ("1.21.0", False), (None, False)])
def test_hardlinked_external_data_is_review_and_cites_only_affected_versions(tmp_path, version, cited):
    f = _hardlinked(tmp_path, version)[DATA]
    assert f.status == "REVIEW"
    assert ("CVE-2026-34446" in f.message) is cited
    assert ("CVE-2026-34445" in f.message) is cited


def test_hardlink_without_cross_cites_nothing(tmp_path):
    f = _hardlinked(tmp_path, "1.20.1", cross=False)[DATA]
    assert f.status == "REVIEW" and "CVE" not in f.message


def test_single_link_sidecar_not_flagged(tmp_path):
    (tmp_path / "rootfs/opt/models").mkdir(parents=True)
    (tmp_path / "rootfs/opt/models/w.data").write_bytes(bytes(16))
    assert DATA not in onnx_bundle(tmp_path, [lib("onnx", "1.14.0")], external="w.data")


# ---------------------------------------------------------------- version cross-checks on external-data findings
@pytest.mark.parametrize("version,cves", [
    ("1.15.0", {"CVE-2024-27318": False, "CVE-2026-34447": True, "CVE-2026-27489": True}),
    ("1.20.0", {"CVE-2026-34447": True, "CVE-2026-27489": False}),
    ("1.21.0", {"CVE-2026-34447": False, "CVE-2026-27489": False}),
])
def test_symlink_cves_follow_their_version_ranges(tmp_path, version, cves):
    d = tmp_path / "rootfs/opt/models"
    d.mkdir(parents=True)
    (d / "w.data").symlink_to("/etc/passwd")
    f = onnx_bundle(tmp_path, [lib("onnx", version)], external="w.data")[DATA]
    for cve, cited in cves.items():
        assert (cve in f.message) is cited, cve


def test_attribute_injection_cve_alone_never_confirms(tmp_path):
    """CVE-2026-34445 is not a path bug: on its own it must not raise a traversal finding to CONFIRMED."""
    f = onnx_bundle(tmp_path, [lib("onnx", "1.20.1")], external="../w.data")[DATA]
    assert f.status == "REVIEW" and "CVE-2026-34445" in f.message


# ---------------------------------------------------------------- C13: custom operator domains
@pytest.mark.parametrize("domain,flagged", [("com.example", True), ("com.microsoft", True), ("ai.onnx.ml", False), ("", False)])
@pytest.mark.parametrize("cross", [True, False])
def test_custom_operator_domain(tmp_path, domain, flagged, cross):
    f = onnx_bundle(tmp_path, cross=cross, domain=domain)
    assert (OPS in f) is flagged
    if flagged:
        assert f[OPS].status == "REVIEW"


def test_function_defined_inside_the_model_is_not_a_custom_operator(tmp_path):
    from onnx import TensorProto, helper
    x, y = (helper.make_tensor_value_info(n, TensorProto.FLOAT, [1]) for n in "XY")
    opsets = [helper.make_opsetid("", 17), helper.make_opsetid("local", 1)]
    fn = helper.make_function("local", "Same", ["a"], ["b"], [helper.make_node("Identity", ["a"], ["b"])], opsets[:1])
    g = helper.make_graph([helper.make_node("Same", ["X"], ["Y"], domain="local")], "g", [x], [y])
    p = tmp_path / "rootfs/opt/models/a.onnx"
    p.parent.mkdir(parents=True)
    p.write_bytes(helper.make_model(g, functions=[fn], opset_imports=opsets).SerializeToString())
    assert OPS not in run(bundle(tmp_path, aibom=[model("opt/models/a.onnx")]))


# ---------------------------------------------------------------- stratified split (dev seeds only)
def test_stratified_dev_split_has_every_stratum_and_matches_the_rules(tmp_path):
    counts = make_stratified(tmp_path, list(range(60)), "dev")
    assert set(counts) == set(STRATA) - UNCOVERED
    assert min(counts.values()) >= STRATUM_MIN
    write_advisories(tmp_path / "adv.json")
    adv = load_advisories(tmp_path / "adv.json")
    clean = 0
    for b in sorted(tmp_path.glob("dev-*")):
        t = json.loads((b / "truth.json").read_text())
        clean += not t["faults"]
        truth = {(x["class"], x["subject"]): x["status"] for x in t["truth"]}
        found = {f.key(): f.status for f in verify(b, adv, REF_DATE).findings}
        assert found == truth, f"{b.name} {t['faults']}"
    assert clean == 15


# ---------------------------------------------------------------- pre-freeze fix 1: weights stored as *.bin
def _bin_sidecar(tmp_path, content: bytes):
    d = tmp_path / "rootfs/opt/models"
    d.mkdir(parents=True)
    (d / "weights.bin").write_bytes(content)
    return onnx_bundle(tmp_path, external="weights.bin")


def _about(findings, name="weights.bin"):
    return {(k[0], v.status) for k, v in findings.items() if name in k[1]}


@pytest.mark.parametrize("content", [bytes(64), b"\x00\x00\x80\x3f" * 16, pickle.dumps({"w": [1.0, 2.0]})])
def test_referenced_bin_without_imports_is_part_of_the_onnx_model(tmp_path, content):
    assert _about(_bin_sidecar(tmp_path, content)) == set()


class _Evil:
    def __reduce__(self):
        return (os.system, ("echo never-executed",))


@pytest.mark.parametrize("protocol", [0, 2, 4])
def test_referenced_bin_that_is_a_malicious_pickle_is_still_confirmed(tmp_path, protocol):
    found = _about(_bin_sidecar(tmp_path, pickle.dumps(_Evil(), protocol=protocol)))
    assert ("C03", "CONFIRMED") in found and ("C13", "CONFIRMED") in found


def test_referenced_bin_with_only_allowlisted_imports_is_still_reported(tmp_path):
    content = pickle.dumps(collections.OrderedDict(w=[0.0]))
    assert ("C03", "CONFIRMED") in _about(_bin_sidecar(tmp_path, content))


def test_unreferenced_bin_in_models_dir_is_still_reported(tmp_path):
    (tmp_path / "rootfs/opt/models").mkdir(parents=True)
    (tmp_path / "rootfs/opt/models/weights.bin").write_bytes(bytes(64))
    assert ("C03", "CONFIRMED") in _about(onnx_bundle(tmp_path))


# ---------------------------------------------------------------- pre-freeze fix 2: runtimes that are not packages
def _runtime(tmp_path, runtime, fmt, name, cross=True):
    write_model(tmp_path / f"rootfs/opt/models/{name}", fmt, "m", "mit", "llama",
                extra={"tmpl": "{{ x }}", "tok": "llama", "ftype": 1})
    f = run(bundle(tmp_path, sbom=[lib("requests", "2.31.0")],
                   aibom=[model(f"opt/models/{name}", **{"unibom:runtime": runtime})]), cross)
    return [v for k, v in f.items() if k == ("C09", f"opt/models/{name}")]


@pytest.mark.parametrize("runtime", ["llama.cpp", "ollama"])
def test_compiled_runtime_missing_from_sbom_is_review(tmp_path, runtime):
    [f] = _runtime(tmp_path, runtime, "gguf", "c.gguf")
    assert f.status == "REVIEW"


@pytest.mark.parametrize("runtime,fmt,name", [("llama-cpp-python", "gguf", "c.gguf"), ("onnxruntime", "onnx", "a.onnx")])
def test_package_runtime_missing_from_sbom_stays_confirmed(tmp_path, runtime, fmt, name):
    [f] = _runtime(tmp_path, runtime, fmt, name)
    assert f.status == "CONFIRMED"

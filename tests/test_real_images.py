"""Tests for scripts/real_images.py on synthetic data only: no image or real model is touched."""
import json
import shutil
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import scripts.real_images as ri  # noqa: E402
from bench.generate import make_bundle  # noqa: E402


def test_adapt_cdxgen_uses_the_location_and_carries_the_file_digest():
    here = {"occurrences": [{"location": "opt/models/a.onnx"}]}
    doc = {"components": [
        {"type": "file", "name": "a.onnx", "hashes": [{"alg": "SHA-256", "content": "ab"}], "evidence": here},
        {"type": "machine-learning-model", "name": "a", "evidence": here,
         "properties": [{"name": "cdx:ai:artifactFormat", "value": "onnx"}]},
        {"type": "machine-learning-model", "name": "remote-model-without-a-file"},
    ]}
    [m] = ri.adapt_cdxgen(doc)
    props = ri._props(m)
    assert props["unibom:file"] == "opt/models/a.onnx" and props["unibom:format"] == "onnx"
    assert m["hashes"][0]["content"] == "ab" and "unibom:runtime" not in props


def test_adapt_aisbom_translates_only_what_is_claimed():
    doc = {"components": [{"type": "machine-learning-model", "name": "opt/models/a.gguf",
                           "properties": [{"name": "aisbom:format", "value": "gguf"},
                                          {"name": "aisbom:gguf:architecture", "value": "llama"}]}]}
    props = ri._props(ri.adapt_aisbom(doc)[0])
    assert props["unibom:file"] == "opt/models/a.gguf" and props["unibom:architecture"] == "llama"
    assert "unibom:chat_template_sha256" not in props


def test_drift_truth():
    old = {"deb:a": {"1"}, "deb:b": {"1"}, "deb:c": {"1"}}
    new = {"deb:a": {"1"}, "deb:b": {"2"}, "deb:d": {"1"}}
    assert ri.drift_truth(old, new) == {("C02", "deb:b"), ("C01", "deb:c"), ("C03", "deb:d")}


def test_audit_sample_covers_every_stratum():
    f = lambda image, cls, i: {"image": image, "class": cls, "status": "CONFIRMED", "subject": f"s{i:03d}", "message": ""}
    findings = [f("a", "C03", i) for i in range(200)] + [f("a", "C09", 1)] + [f("b", "C07", i) for i in range(5)]
    rows = ri.audit_sample(findings)
    assert len(rows) == 30
    assert {(r["image"], r["class"]) for r in rows} == {("a", "C03"), ("a", "C09"), ("b", "C07")}
    assert {r["stratum_size"] for r in rows} == {200, 1, 5}


def _fake_target(work: Path, seed_dir: Path) -> Path:
    """A clean synthetic Debian-style bundle laid out like a prepared target."""
    for seed in range(40):
        b = Path(ri_bundle(seed_dir, seed)["bundle"])
        if (b / "rootfs/var/lib/dpkg/status").is_file():
            shutil.copytree(b, work / "onnxruntime/bundle")
            aibom = json.loads((b / "bom/aibom.cdx.json").read_text())
            model = ri._props(aibom["components"][0])["unibom:file"]
            (work / "onnxruntime/provenance.json").write_text(json.dumps({"model": {"path": model}}))
            return work / "onnxruntime/bundle"
    raise AssertionError("no Debian-style bundle found")


def ri_bundle(out, seed):
    return make_bundle(out, seed, "dev", force_faults=[])


def test_mutations_are_detected_on_a_synthetic_target(tmp_path, monkeypatch):
    monkeypatch.setattr(ri, "WORK", tmp_path / "work")
    bundle = _fake_target(tmp_path / "work", tmp_path / "gen")
    res = ri.mutations("onnxruntime")
    assert [(r["id"], r["outcome"]) for r in res] == [("M1", "detected"), ("M2", "detected"), ("M3", "detected")]
    assert not (bundle / "rootfs" / ri.MUTATION_CONFIG).parent.exists()


def test_drift_matches_package_metadata_on_a_synthetic_target(tmp_path, monkeypatch):
    monkeypatch.setattr(ri, "WORK", tmp_path / "work")
    bundle = _fake_target(tmp_path / "work", tmp_path / "gen")
    base = tmp_path / "work/drift-base"
    shutil.copytree(bundle / "rootfs", base / "rootfs")
    status = base / "rootfs/var/lib/dpkg/status"
    paragraphs = [p for p in status.read_text().split("\n\n") if p.strip()]
    dropped = next(p for p in paragraphs if p.startswith("Package: curl\n"))
    status.write_text("\n\n".join(p for p in paragraphs if p != dropped) + "\n")     # curl is "new" in the target
    sbom = json.loads((bundle / "bom/sbom.cdx.json").read_text())
    sbom["components"] = [c for c in sbom["components"] if c["name"] != "curl"]
    (base / "sbom.cdx.json").write_text(json.dumps(sbom))
    res = ri.drift()
    assert res["expected"] == 1 and res["matched"] == 1 and res["missed"] == [] and res["unexpected"] == []


def test_targets_are_pinned():
    for t in [*ri.TARGETS.values(), {"image": ri.DRIFT_BASE}]:
        assert "@sha256:" in t["image"] and len(t["image"].split("@sha256:")[1]) == 64
    for t in ri.TARGETS.values():
        assert t["model"] in [f["path"] for f in t["files"]]
        for f in t["files"]:
            revision_pinned = "/resolve/" in f["url"] and len(f["url"].split("/resolve/")[1].split("/")[0]) == 40
            assert (f["sha256"] and len(f["sha256"]) == 64) or revision_pinned
            assert not f["path"].startswith("/") and ".." not in f["path"].split("/")


def _fake_download(cmd):
    out = Path(cmd[cmd.index("-o") + 1])
    out.write_bytes(cmd[-1].encode())          # the "file" is its URL, so digests are predictable


def test_prepare_builds_a_bundle_with_all_files(tmp_path, monkeypatch):
    digest = ri.hashlib.sha256(b"https://x/model").hexdigest()
    target = {"image": "img@sha256:0", "model": "opt/models/m.gguf",
              "files": [ri._file("opt/models/m.gguf", "https://x/model", digest),
                        ri._file("opt/models/config.json", "https://x/config")]}

    def fake_sh(*cmd):
        if cmd[0] == "curl":
            _fake_download(cmd)
            return ""
        return "{}" if cmd[:2] == ("docker", "run") else "sha256:theia"

    monkeypatch.setattr(ri, "WORK", tmp_path / "work")
    monkeypatch.setattr(ri, "TOOLS", tmp_path / "tools")
    (tmp_path / "tools/cdxgen").mkdir(parents=True)
    (tmp_path / "tools/aisbom").mkdir()
    monkeypatch.setattr(ri, "TARGETS", {"t": target})
    monkeypatch.setattr(ri, "sh", fake_sh)
    monkeypatch.setattr(ri, "export_image", lambda ref, rootfs: rootfs.mkdir(parents=True) or {})
    monkeypatch.setattr(ri, "syft_sbom", lambda rootfs: "{}")
    monkeypatch.setattr(ri, "syft_version", lambda: "0")
    monkeypatch.setattr(ri, "third_party_aibom", lambda rootfs, rel: (ri.wrap_aibom([], "none"), {"tool": "none"}))
    ri.prepare("t")
    info = json.loads((tmp_path / "work/t/provenance.json").read_text())
    assert [f["path"] for f in info["model"]["files"]] == ["opt/models/m.gguf", "opt/models/config.json"]
    assert (tmp_path / "work/t/bundle/rootfs/opt/models/config.json").read_bytes() == b"https://x/config"
    assert info["bom_tools"]["aibom"] == {"tool": "none"}


def test_download_with_wrong_digest_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(ri, "sh", lambda *cmd: _fake_download(cmd) or "")
    with pytest.raises(SystemExit):
        ri.add_files([ri._file("m", "https://x/model", "0" * 64)], tmp_path / "dl", tmp_path / "rootfs")
    assert not (tmp_path / "rootfs/m").exists()


def test_whole_run_on_synthetic_targets_without_the_optional_one(tmp_path, monkeypatch):
    monkeypatch.setattr(ri, "WORK", tmp_path / "work")
    monkeypatch.setattr(ri, "OUT", tmp_path / "out")
    monkeypatch.setattr(ri, "check_frozen", lambda: "test")
    monkeypatch.setattr(ri, "TARGETS", {"onnxruntime": {"image": "synthetic"}, "vllm": {"image": "synthetic"}})
    bundle = _fake_target(tmp_path / "work", tmp_path / "gen")
    prov = tmp_path / "work/onnxruntime/provenance.json"
    info = json.loads(prov.read_text())
    info["model"]["files"] = [{"path": info["model"]["path"]}, {"path": "opt/models/not-there"}]
    prov.write_text(json.dumps(info))
    shutil.copytree(bundle / "rootfs", tmp_path / "work/drift-base/rootfs")
    shutil.copy(bundle / "bom/sbom.cdx.json", tmp_path / "work/drift-base/sbom.cdx.json")
    (tmp_path / "work/drift-base/provenance.json").write_text("{}")
    ri.run()
    res = json.loads((tmp_path / "out/real_images.json").read_text())
    assert res["not_tested"] == ["vllm"]
    added = res["images"]["onnxruntime"]["added_files"]
    assert added[info["model"]["path"]] and added["opt/models/not-there"] is None
    assert (tmp_path / "out/real_images_audit.csv").is_file()
    assert json.loads((tmp_path / "out/real_drift_mutations.json").read_text())["mutations"]
    with pytest.raises(SystemExit):
        ri.run()                                   # run-once guard

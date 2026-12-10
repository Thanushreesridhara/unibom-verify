"""Tests for scripts/real_images.py on synthetic data only: no image or real model is touched."""
import json
import shutil
import sys
from pathlib import Path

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

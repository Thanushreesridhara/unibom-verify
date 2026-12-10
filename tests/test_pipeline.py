"""SARIF output, exit codes and the helpers of the real-image script (no Docker or network needed)."""
import io
import json
import sys
import tarfile
from pathlib import Path

import jsonschema
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from bench.baselines import b0_schema  # noqa: E402
from bench.generate import REF_DATE, make_bundle, write_advisories  # noqa: E402
from scripts.real_images import audit_sample, extract, make_aibom, summarise  # noqa: E402
from test_fixes import bundle  # noqa: E402
from unibom.__main__ import main  # noqa: E402
from unibom.sarif import to_sarif  # noqa: E402
from unibom.verify import load_advisories, verify  # noqa: E402

SCHEMA = json.loads((Path(__file__).parent / "schemas" / "sarif-schema-2.1.0.json").read_text())


# ---------------------------------------------------------------- SARIF
@pytest.mark.parametrize("seed,faults", [(0, []), (3, ["C01", "C05", "C13"]), (5, ["C09/opset", "C18/pqc-lib"])])
def test_sarif_validates_against_schema(tmp_path, seed, faults):
    write_advisories(tmp_path / "adv.json")
    b = Path(make_bundle(tmp_path, seed, "dev", force_faults=faults)["bundle"])
    rep = verify(b, load_advisories(tmp_path / "adv.json"), REF_DATE)
    doc = to_sarif(rep)
    jsonschema.validate(doc, SCHEMA)
    results = doc["runs"][0]["results"]
    assert len(results) == len(rep.findings)
    rules = [r["id"] for r in doc["runs"][0]["tool"]["driver"]["rules"]]
    assert all(rules[r["ruleIndex"]] == r["ruleId"] for r in results)
    assert all(r["level"] == "note" for r in results if r["ruleId"] == "C15")


def test_sarif_of_a_report_without_findings_validates(tmp_path):
    jsonschema.validate(to_sarif(verify(bundle(tmp_path, sbom=[]), None, REF_DATE)), SCHEMA)


def test_sarif_location_is_relative_to_the_working_directory(tmp_path, monkeypatch):
    (tmp_path / "dev").mkdir()
    b = bundle(tmp_path / "dev", files={"etc/app/tls.conf": "integrity_hash = md5\n"})
    monkeypatch.chdir(tmp_path)
    (result,) = to_sarif(verify(b, None, REF_DATE))["runs"][0]["results"]
    assert result["level"] == "error"
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "dev/rootfs/etc/app/tls.conf"


# ---------------------------------------------------------------- exit codes
@pytest.mark.parametrize("files,fail_on,code", [
    ({"etc/app/tls.conf": "integrity_hash = md5\n"}, "confirmed", 1),              # CONFIRMED
    ({"etc/app/tls.conf": "integrity_hash = md5\n"}, "review", 1),
    ({"opt/models/x.pkl": b"\x80\x04cmymod\nthing\n."}, "confirmed", 1),           # undeclared model: CONFIRMED C03
    ({"etc/app/tls.conf": "ciphers = ECDHE-RSA-AES128-GCM-SHA256\n"}, "review", 0),  # only informational C15
    ({}, "review", 0),
])
def test_fail_on(tmp_path, capsys, files, fail_on, code):
    b = bundle(tmp_path, files=files, sbom=[], aibom=[])
    assert main(["verify", str(b), "--fail-on", fail_on]) == code


def test_fail_on_review_catches_a_review_finding(tmp_path, capsys):
    from bench.generate import write_model
    write_model(tmp_path / "rootfs/opt/models/a.gguf", "gguf", "a", "mit", "llama",
                extra={"tmpl": "{{ ().__class__ }}", "tok": "llama", "ftype": 1})
    entry = {"type": "machine-learning-model", "name": "a", "version": "1",
             "properties": [{"name": "unibom:file", "value": "opt/models/a.gguf"}]}
    from unibom.verify import verify as v
    b = bundle(tmp_path, aibom=[entry])
    confirmed = [f for f in v(b, None, REF_DATE).findings if f.status == "CONFIRMED" and f.cls != "C08"]
    assert not confirmed
    assert main(["verify", str(b), "--fail-on", "review"]) == 1


def test_sarif_format_on_the_command_line(tmp_path, capsys):
    assert main(["verify", str(bundle(tmp_path, sbom=[])), "--format", "sarif"]) == 0
    jsonschema.validate(json.loads(capsys.readouterr().out), SCHEMA)


# ---------------------------------------------------------------- real-image helpers
def test_extract_keeps_files_and_drops_links_and_traversal(tmp_path):
    tar = tmp_path / "x.tar"
    with tarfile.open(tar, "w") as tf:
        def add(name, data=b"hi", kind=None, link=""):
            info = tarfile.TarInfo(name)
            if kind:
                info.type, info.linkname = kind, link
                tf.addfile(info)
            else:
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
        add("etc/ok.conf")
        add("../outside")
        add("etc/passwd-link", kind=tarfile.SYMTYPE, link="/etc/passwd")
        add("etc/hard", kind=tarfile.LNKTYPE, link="etc/ok.conf")
    info = extract(tar, tmp_path / "rootfs")
    assert (tmp_path / "rootfs/etc/ok.conf").read_bytes() == b"hi"
    assert not (tmp_path / "outside").exists()
    assert not (tmp_path / "rootfs/etc/passwd-link").exists() and not (tmp_path / "rootfs/etc/hard").exists()
    assert info["links_and_special_entries_skipped"] >= 2


def test_generated_aibom_is_valid_and_skips_python_packages(tmp_path):
    root = tmp_path / "rootfs"
    for rel in ("models/a.onnx", "models/b.tflite", "x/pytorch_model.bin", "x/other.bin",
                "usr/lib/python3/site-packages/p/test.pkl"):
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_bytes(b"data")
    doc = make_aibom(root)
    assert [c["bom-ref"] for c in doc["components"]] == ["models/a.onnx", "models/b.tflite", "x/pytorch_model.bin"]
    (tmp_path / "bom").mkdir()
    (tmp_path / "bom/aibom.cdx.json").write_text(json.dumps(doc))
    assert b0_schema(tmp_path)[1] == 0


def _finding(i, cls="C01", status="CONFIRMED"):
    return {"image": "x", "class": cls, "status": status, "subject": f"s{i:03d}", "message": "m"}


def test_audit_sample_is_seeded_and_excludes_unaudited():
    findings = [_finding(i) for i in range(100)] + [_finding(200, "C08"), _finding(201, "C15", "REVIEW"),
                                                    _finding(202, "C01", "UNVERIFIABLE")]
    sample = audit_sample(findings)
    assert len(sample) == 30 and sample == audit_sample(list(reversed(findings)))
    assert all(r["subject"] < "s100" for r in sample)
    assert len(audit_sample(findings[:5])) == 5


def test_audit_summary_needs_every_verdict():
    rows = audit_sample([_finding(i) for i in range(4)])
    with pytest.raises(ValueError):
        summarise(rows)
    for r, v in zip(rows, ["TP", "TP", "FP", "tp"]):
        r["verdict"] = v
    assert "False positives: 1 (25%" in summarise(rows)

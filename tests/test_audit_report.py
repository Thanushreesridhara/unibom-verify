import pytest

from scripts.audit_report import path_type, paths, report


def row(i, verdict, cause="", cls="C01", size="10"):
    return {"id": str(i), "image": "vllm", "class": cls, "status": "CONFIRMED", "subject": f"s{i}",
            "stratum_size": size, "verdict": verdict, "cause": cause}


def test_path_type():
    sp = "opt/venv/lib/python3.12/site-packages/"
    assert path_type(sp + "networkx/readwrite/tests/test_graphml.py#L1000") == "tests"
    assert path_type(sp + "pkg/examples/run.py#L3") == "docs or examples"
    assert path_type(sp + "transformers/modelcard.py#L87") == "other site-packages file"
    assert path_type("generic:ffmpeg") == "not a file path"


def test_report_is_per_stratum_and_has_no_overall_rate():
    text = report([row(1, "FP", "code line"), row(2, "TP", "LOW-VALUE: harmless", "C05", "2"), row(3, "TP", cls="C07")])
    assert "| vllm | C01 | 10 | 1 | 0/1 | 0/1 | 1/1 |" in text
    assert "| C05 | 2 | 1 | 1/1 | 1/1 | 0/1 |" in text
    assert "%" not in text


@pytest.mark.parametrize("bad", [row(1, ""), row(1, "FP"), row(1, "FP", "LOW-VALUE: x")])
def test_report_refuses_incomplete_or_inconsistent_rows(bad):
    with pytest.raises(ValueError):
        report([bad])


def test_paths_skips_unverifiable():
    sp = "x/site-packages/a/b.py#L1"
    findings = [{**row(1, ""), "subject": sp}, {**row(2, ""), "subject": "generic:bash", "status": "UNVERIFIABLE"}]
    assert "| other site-packages file | 1 (100.0%) | 1 (100.0%) |" in paths(findings, findings[:1])

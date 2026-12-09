"""Per-class rule tests, clean-bundle test and CycloneDX 1.6 schema validation.

All bundles are synthetic and use dev seeds only (rule development must not touch the test split).
"""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from bench.generate import FAULTS, REF_DATE, make_bundle, write_advisories  # noqa: E402
from unibom.verify import load_advisories, verify  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
CLASSES = sorted(FAULTS)
SEEDS = [3, 17]


@pytest.fixture(scope="module")
def advisories(tmp_path_factory):
    p = tmp_path_factory.mktemp("adv") / "advisories.json"
    write_advisories(p)
    return load_advisories(str(p))


def _run(tmp_path, seed, faults, advisories):
    r = make_bundle(tmp_path, seed, "dev", force_faults=faults)
    b = Path(r["bundle"])
    truth = json.loads((b / "truth.json").read_text())
    T = {(x["class"], x["subject"]) for x in truth["truth"]}
    P = {f.key() for f in verify(b, advisories, REF_DATE).findings}
    return r, b, T, P


def _applicable_seeds(tmp_path, cls, advisories, want=2):
    """First `want` dev seeds where the fault can be injected (some faults need a particular model format)."""
    out = []
    for seed in range(60):
        r, _, T, P = _run(tmp_path / f"s{seed}", seed, [cls], advisories)
        if r["faults"] == [cls]:
            out.append((seed, T, P))
        if len(out) == want:
            break
    return out


@pytest.mark.parametrize("cls", CLASSES)
def test_single_fault(tmp_path, advisories, cls):
    runs = _applicable_seeds(tmp_path, cls, advisories)
    assert len(runs) == 2, f"{cls} could not be injected on enough dev seeds"
    for seed, T, P in runs:
        fault_truth = T - {("C02", "generic:vendor-fw-blob")}   # benign opaque blob, present on some clean devices
        assert fault_truth and all(c == cls for c, _ in fault_truth), f"truth has other classes: {T}"
        assert P == T, f"seed {seed}: FP={sorted(P - T)} FN={sorted(T - P)}"


@pytest.mark.parametrize("seed", range(20))
def test_clean_bundle_has_no_findings(tmp_path, advisories, seed):
    # SPEC: clean bundles may hold an opaque blob whose correct answer is an UNVERIFIABLE C02.
    r, b, T, P = _run(tmp_path, seed, [], advisories)
    allowed = {("C02", "generic:vendor-fw-blob")}
    assert T <= allowed
    assert P == T, f"FP={sorted(P - T)} FN={sorted(T - P)}"
    statuses = {f.status for f in verify(b, advisories, REF_DATE).findings}
    assert statuses <= {"UNVERIFIABLE"}, statuses


def _validator():
    from cyclonedx.schema import SchemaVersion
    from cyclonedx.validation.json import JsonStrictValidator
    return JsonStrictValidator(SchemaVersion.V1_6)


@pytest.mark.parametrize("seed", range(10))
def test_generated_boms_validate_cyclonedx_1_6(tmp_path, seed):
    v = _validator()
    r = make_bundle(tmp_path, seed, "dev")
    for name in ("sbom", "cbom", "aibom"):
        doc = (Path(r["bundle"]) / "bom" / f"{name}.cdx.json").read_text()
        err = v.validate_str(doc)
        assert err is None, f"{name} of seed {seed} invalid: {err}"

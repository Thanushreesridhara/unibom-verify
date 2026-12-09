import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
from comparable_classes import comparable_counts  # noqa: E402
from stats import wilson  # noqa: E402


def test_wilson_known_values():
    lo, hi = wilson(94, 94)
    assert hi == pytest.approx(1.0) and lo == pytest.approx(0.9609, abs=1e-3)
    lo, hi = wilson(27, 51)
    assert (lo, hi) == pytest.approx((0.3963, 0.6577), abs=2e-3)
    lo, hi = wilson(0, 94)
    assert lo == 0.0 and hi == pytest.approx(0.0391, abs=1e-3)
    lo, hi = wilson(5, 10)
    assert (lo, hi) == pytest.approx((0.2366, 0.7634), abs=1e-3)


def test_wilson_edge_cases():
    assert wilson(0, 0) is None
    with pytest.raises(ValueError):
        wilson(3, 2)


def test_comparable_counts_sums_only_listed_classes():
    r = {"per_class": {"C01": {"tp": 2, "fn": 1, "fp": 0}, "C09": {"tp": 5, "fn": 5, "fp": 5}, "C13": {"tp": 1, "fn": 0, "fp": 3}}}
    assert comparable_counts(r) == {"tp": 3, "fn": 1, "fp": 3, "n": 4}

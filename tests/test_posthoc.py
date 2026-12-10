"""Tests for the post-hoc false-positive fixes (docs/SPEC.md). Each also checks what must still be reported."""
import pickle

from test_fixes import bundle
from test_v4 import lib, model, run


def test_source_code_mention_is_not_a_missing_model(tmp_path):
    f = run(bundle(tmp_path, files={"opt/app/x.py": "# see org/model\n"},
                   aibom=[model("opt/app/x.py#L1"), model("opt/models/gone.gguf")]))
    assert ("C01", "opt/app/x.py#L1") not in f
    assert ("C01", "opt/models/gone.gguf") in f

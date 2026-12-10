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

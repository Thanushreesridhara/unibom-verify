"""One test per AUTOMATED row of docs/G7_AI_SBOM_MAPPING.md: the rule fires on a false claim and not on a true one.

Hand-built synthetic bundles; model files are only written and parsed.
"""
import hashlib

from bench.generate import write_model
from scripts.g7_mapping import ELEMENTS, missing_tests, totals
from test_fixes import bundle, prop
from test_v4 import lib, run

PATH = "opt/models/m.gguf"


def _model(tmp_path, digest=None, arch="llama", tokenizer="llama", licence="MIT"):
    """A GGUF file (architecture llama, tokenizer llama, licence mit) and an AI-BOM entry with the given claims."""
    p = tmp_path / "rootfs" / PATH
    write_model(p, "gguf", "m", "mit", "llama", extra={"tmpl": "{{ x }}", "tok": "llama", "ftype": 1})
    comp = {"type": "machine-learning-model", "name": "m", "version": "1", "licenses": [{"license": {"id": licence}}],
            "hashes": [{"alg": "SHA-256", "content": digest or hashlib.sha256(p.read_bytes()).hexdigest()}],
            "properties": prop(**{"unibom:file": PATH, "unibom:architecture": arch, "unibom:tokenizer": tokenizer})}
    return run(bundle(tmp_path, aibom=[comp]))


def test_true_model_claims_raise_none_of_the_checks(tmp_path):
    assert not {k[0] for k in _model(tmp_path)} & {"C01", "C03", "C10", "C12", "C17"}


def test_model_hash_value(tmp_path):
    assert ("C10", PATH) in _model(tmp_path, digest="0" * 64)


def test_model_properties_architecture(tmp_path):
    assert ("C10", PATH) in _model(tmp_path, arch="mamba")


def test_model_input_output_properties_tokenizer(tmp_path):
    assert ("C17", f"{PATH}:tokenizer") in _model(tmp_path, tokenizer="gpt2")


def test_model_license(tmp_path):
    assert ("C12", PATH) in _model(tmp_path, licence="CC-BY-4.0")


def test_system_components(tmp_path):
    write_model(tmp_path / "rootfs/opt/models/undeclared.gguf", "gguf", "u", "mit", "llama")
    f = run(bundle(tmp_path, aibom=[{"type": "machine-learning-model", "name": "gone",
                                     "properties": prop(**{"unibom:file": "opt/models/gone.gguf"})}]))
    assert ("C01", "opt/models/gone.gguf") in f
    assert ("C03", "opt/models/undeclared.gguf") in f


def test_infrastructure_software(tmp_path):
    files = {"lib/site-packages/torch-2.0.0.dist-info/METADATA": "Name: torch\nVersion: 2.0.0\n"}
    f = run(bundle(tmp_path, files=files, sbom=[lib("torch", "9.9.9"), lib("ghost", "1.0")]))
    assert ("C02", "pypi:torch") in f
    assert ("C01", "pypi:ghost") in f


def test_the_mapping_covers_all_50_elements_and_cites_existing_tests():
    assert len(ELEMENTS) == 50 and sum(totals().values()) == 50
    assert missing_tests() == []

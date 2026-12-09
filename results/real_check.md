# Real-artifact check

This shows that the extractors work on real files. It does **not** measure detection rates, and nothing here
transfers to the synthetic-benchmark numbers. No model was loaded with pickle or torch. All values come from
`scripts/real_check.py` (`results/real_check.json`).

## Part 1: public models

| Model file | Size | sha256 matches `sha256sum` | size matches | format detected | official reader agrees | HF card licence | licence readable from file |
|---|---|---|---|---|---|---|---|
| ggml-org/tiny-llamas/stories15M-q8_0.gguf | 26671328 | True | True | True | True | None | False |
| sentence-transformers/all-MiniLM-L6-v2/model.safetensors | 90868376 | True | True | True | n/a (no shared field) | apache-2.0 | False |
| sentence-transformers/all-MiniLM-L6-v2/onnx/model_qint8_avx512.onnx | 23026053 | True | True | True | n/a (no shared field) | apache-2.0 | False |

Official-reader details (independent of UniBOM code): stories15M-q8_0.gguf: {'architecture': 'llama', 'n_tensors': 57}; model.safetensors: {'n_tensors': 104, 'metadata': {'format': 'pt'}}; onnx/model_qint8_avx512.onnx: {'producer': 'onnx.quantize', 'n_nodes': 975, 'metadata': {'onnx.infer': 'onnxruntime.quant'}}

## Part 2: python:3.12-slim root filesystem vs Syft

- UniBOM packages: 88 (by ecosystem {'deb': 87, 'pypi': 1}); Syft packages: 88 ({'deb': 87, 'pypi': 1})
- In both: 88; version disagreements among those: 0
- Only UniBOM (0): []
- Only Syft (0): []
- Version disagreements: []

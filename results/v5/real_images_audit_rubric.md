# Real container images: manual audit of sampled findings

**Marked under the written rubric, after a first pass on the same findings.**

One author, not blinded; the rubric (`audit_rubric.md`) was written by the tool's developer. A stratified
sample, so it says nothing about recall. C08, C15 and UNVERIFIABLE findings were not sampled.

## Per stratum

| Image | Class | Findings in stratum | Audited | TP | TP that are low-value | FP |
|---|---|---|---|---|---|---|
| llamacpp | C05 | 2 | 1 | 1/1 | 1/1 | 0/1 |
| llamacpp | C09 | 1 | 1 | 1/1 | 0/1 | 0/1 |
| ollama | C03 | 7 | 1 | 0/1 | 0/1 | 1/1 |
| ollama | C05 | 2 | 1 | 1/1 | 1/1 | 0/1 |
| onnxruntime | C09 | 1 | 1 | 0/1 | 0/1 | 1/1 |
| vllm | C01 | 1304 | 19 | 0/19 | 0/19 | 19/19 |
| vllm | C03 | 83 | 2 | 0/2 | 0/2 | 2/2 |
| vllm | C05 | 2 | 1 | 1/1 | 1/1 | 0/1 |
| vllm | C07 | 5 | 1 | 1/1 | 1/1 | 0/1 |
| vllm | C12 | 8 | 1 | 0/1 | 0/1 | 1/1 |
| vllm | C16 | 2 | 1 | 0/1 | 0/1 | 1/1 |

## Per class

| Class | Findings in audited strata | Audited | TP | TP that are low-value | FP |
|---|---|---|---|---|---|
| C01 | 1304 | 19 | 0/19 | 0/19 | 19/19 |
| C03 | 90 | 3 | 0/3 | 0/3 | 3/3 |
| C05 | 6 | 3 | 3/3 | 3/3 | 0/3 |
| C07 | 5 | 1 | 1/1 | 1/1 | 0/1 |
| C09 | 2 | 2 | 1/2 | 0/2 | 1/2 |
| C12 | 8 | 1 | 0/1 | 0/1 | 1/1 |
| C16 | 2 | 1 | 0/1 | 0/1 | 1/1 |

## Causes

- TP llamacpp C05 `cbom:SHA-1`: LOW-VALUE: from the certificate store
- FP ollama C03 `root/.ollama/models/blobs/sha256-f02dd72bb2423204352eabc5637b44d79d17f109fdb510a7c51455892aa2d216`: settings file and not a model
- TP ollama C05 `cbom:RSA-PKCS1-1.5-SHA-1`: LOW-VALUE: from the certificate store
- FP onnxruntime C09 `opt/models/model.onnx`: runtime is present but was missed
- FP vllm C01 `opt/venv/lib/python3.12/site-packages/huggingface_hub/hub_mixin.py#L134`: source code line listed as a model
- FP vllm C01 `opt/venv/lib/python3.12/site-packages/model_hosting_container_standards/common/custom_code_ref_resolver/function_loader.py#L31`: source code line listed as a model
- FP vllm C01 `opt/venv/lib/python3.12/site-packages/networkx/readwrite/tests/test_graphml.py#L1000`: source code line listed as a model
- FP vllm C01 `opt/venv/lib/python3.12/site-packages/pydantic/v1/schema.py#L428`: source code line listed as a model
- FP vllm C01 `opt/venv/lib/python3.12/site-packages/torch/utils/bundled_inputs.py#L132`: source code line listed as a model
- FP vllm C01 `opt/venv/lib/python3.12/site-packages/torchaudio/pipelines/_wav2vec2/utils.py#L27`: source code line listed as a model
- FP vllm C01 `opt/venv/lib/python3.12/site-packages/transformers/activations_tf.py#L101`: source code line listed as a model
- FP vllm C01 `opt/venv/lib/python3.12/site-packages/transformers/modelcard.py#L87`: source code line listed as a model
- FP vllm C01 `opt/venv/lib/python3.12/site-packages/transformers/models/deepseek_v2/modeling_deepseek_v2.py#L591`: source code line listed as a model
- FP vllm C01 `opt/venv/lib/python3.12/site-packages/transformers/models/deprecated/vit_hybrid/configuration_vit_hybrid.py#L31`: source code line listed as a model
- FP vllm C01 `opt/venv/lib/python3.12/site-packages/transformers/models/longt5/modeling_flax_longt5.py#L1831`: source code line listed as a model
- FP vllm C01 `opt/venv/lib/python3.12/site-packages/transformers/models/nemotron/modeling_nemotron.py#L898`: source code line listed as a model
- FP vllm C01 `opt/venv/lib/python3.12/site-packages/transformers/models/omdet_turbo/configuration_omdet_turbo.py#L31`: source code line listed as a model
- FP vllm C01 `opt/venv/lib/python3.12/site-packages/transformers/models/parakeet/modeling_parakeet.py#L483`: source code line listed as a model
- FP vllm C01 `opt/venv/lib/python3.12/site-packages/transformers/models/speecht5/modeling_speecht5.py#L2218`: source code line listed as a model
- FP vllm C01 `opt/venv/lib/python3.12/site-packages/transformers/models/umt5/modeling_umt5.py#L1075`: source code line listed as a model
- FP vllm C01 `opt/venv/lib/python3.12/site-packages/transformers/models/vision_text_dual_encoder/modeling_tf_vision_text_dual_encoder.py#L281`: source code line listed as a model
- FP vllm C01 `opt/venv/lib/python3.12/site-packages/transformers/models/wav2vec2/modeling_flax_wav2vec2.py#L1069`: source code line listed as a model
- FP vllm C01 `opt/venv/lib/python3.12/site-packages/transformers/models/yolos/modeling_yolos.py#L645`: source code line listed as a model
- FP vllm C03 `opt/uv/python/cpython-3.12.12-linux-x86_64-gnu/lib/tcl9.0/encoding/cp874.enc`: text encoding table and not a model
- FP vllm C03 `opt/uv/python/cpython-3.12.12-linux-x86_64-gnu/lib/tcl9.0/encoding/shiftjis.enc`: text encoding table and not a model
- TP vllm C05 `cbom:RSA-PKCS1-1.5-SHA-1`: LOW-VALUE: from the certificate store
- TP vllm C07 `usr/share/ca-certificates/mozilla/Security_Communication_Root_CA.crt`: LOW-VALUE: old root certificate
- FP vllm C12 `pypi:torchaudio`: licence is actually correct
- FP vllm C16 `opt/uv/python/cpython-3.12.12-linux-x86_64-gnu/lib/python3.12/lib2to3/Grammar3.12.12.final.0.pickle`: part of Python and not a model

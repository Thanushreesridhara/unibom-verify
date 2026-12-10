# Real container images: manual audit of sampled findings

**First pass, recorded before the written rubric existed. Low-value findings were not marked.**

One author, not blinded; the rubric (`audit_rubric.md`) was written by the tool's developer. A stratified
sample, so it says nothing about recall. C08, C15 and UNVERIFIABLE findings were not sampled.

## Per stratum

| Image | Class | Findings in stratum | Audited | TP | TP that are low-value | FP |
|---|---|---|---|---|---|---|
| llamacpp | C05 | 2 | 1 | 1/1 | 0/1 | 0/1 |
| llamacpp | C09 | 1 | 1 | 1/1 | 0/1 | 0/1 |
| ollama | C03 | 7 | 1 | 0/1 | 0/1 | 1/1 |
| ollama | C05 | 2 | 1 | 1/1 | 0/1 | 0/1 |
| onnxruntime | C09 | 1 | 1 | 0/1 | 0/1 | 1/1 |
| vllm | C01 | 1304 | 19 | 0/19 | 0/19 | 19/19 |
| vllm | C03 | 83 | 2 | 0/2 | 0/2 | 2/2 |
| vllm | C05 | 2 | 1 | 1/1 | 0/1 | 0/1 |
| vllm | C07 | 5 | 1 | 1/1 | 0/1 | 0/1 |
| vllm | C12 | 8 | 1 | 0/1 | 0/1 | 1/1 |
| vllm | C16 | 2 | 1 | 0/1 | 0/1 | 1/1 |

## Per class

| Class | Findings in audited strata | Audited | TP | TP that are low-value | FP |
|---|---|---|---|---|---|
| C01 | 1304 | 19 | 0/19 | 0/19 | 19/19 |
| C03 | 90 | 3 | 0/3 | 0/3 | 3/3 |
| C05 | 6 | 3 | 3/3 | 0/3 | 0/3 |
| C07 | 5 | 1 | 1/1 | 0/1 | 0/1 |
| C09 | 2 | 2 | 1/2 | 0/2 | 1/2 |
| C12 | 8 | 1 | 0/1 | 0/1 | 1/1 |
| C16 | 2 | 1 | 0/1 | 0/1 | 1/1 |

## Causes

- FP ollama C03 `root/.ollama/models/blobs/sha256-f02dd72bb2423204352eabc5637b44d79d17f109fdb510a7c51455892aa2d216`: settings JSON and not model weights
- FP onnxruntime C09 `opt/models/model.onnx`: runtime library is present but the tool did not find it
- FP vllm C01 `opt/venv/lib/python3.12/site-packages/huggingface_hub/hub_mixin.py#L134`: line of library source code listed as a model by the AI-BOM step
- FP vllm C01 `opt/venv/lib/python3.12/site-packages/model_hosting_container_standards/common/custom_code_ref_resolver/function_loader.py#L31`: line of library source code listed as a model by the AI-BOM step
- FP vllm C01 `opt/venv/lib/python3.12/site-packages/networkx/readwrite/tests/test_graphml.py#L1000`: line of library source code listed as a model by the AI-BOM step
- FP vllm C01 `opt/venv/lib/python3.12/site-packages/pydantic/v1/schema.py#L428`: line of library source code listed as a model by the AI-BOM step
- FP vllm C01 `opt/venv/lib/python3.12/site-packages/torch/utils/bundled_inputs.py#L132`: line of library source code listed as a model by the AI-BOM step
- FP vllm C01 `opt/venv/lib/python3.12/site-packages/torchaudio/pipelines/_wav2vec2/utils.py#L27`: line of library source code listed as a model by the AI-BOM step
- FP vllm C01 `opt/venv/lib/python3.12/site-packages/transformers/activations_tf.py#L101`: line of library source code listed as a model by the AI-BOM step
- FP vllm C01 `opt/venv/lib/python3.12/site-packages/transformers/modelcard.py#L87`: line of library source code listed as a model by the AI-BOM step
- FP vllm C01 `opt/venv/lib/python3.12/site-packages/transformers/models/deepseek_v2/modeling_deepseek_v2.py#L591`: line of library source code listed as a model by the AI-BOM step
- FP vllm C01 `opt/venv/lib/python3.12/site-packages/transformers/models/deprecated/vit_hybrid/configuration_vit_hybrid.py#L31`: line of library source code listed as a model by the AI-BOM step
- FP vllm C01 `opt/venv/lib/python3.12/site-packages/transformers/models/longt5/modeling_flax_longt5.py#L1831`: line of library source code listed as a model by the AI-BOM step
- FP vllm C01 `opt/venv/lib/python3.12/site-packages/transformers/models/nemotron/modeling_nemotron.py#L898`: line of library source code listed as a model by the AI-BOM step
- FP vllm C01 `opt/venv/lib/python3.12/site-packages/transformers/models/omdet_turbo/configuration_omdet_turbo.py#L31`: line of library source code listed as a model by the AI-BOM step
- FP vllm C01 `opt/venv/lib/python3.12/site-packages/transformers/models/parakeet/modeling_parakeet.py#L483`: line of library source code listed as a model by the AI-BOM step
- FP vllm C01 `opt/venv/lib/python3.12/site-packages/transformers/models/speecht5/modeling_speecht5.py#L2218`: line of library source code listed as a model by the AI-BOM step
- FP vllm C01 `opt/venv/lib/python3.12/site-packages/transformers/models/umt5/modeling_umt5.py#L1075`: line of library source code listed as a model by the AI-BOM step
- FP vllm C01 `opt/venv/lib/python3.12/site-packages/transformers/models/vision_text_dual_encoder/modeling_tf_vision_text_dual_encoder.py#L281`: line of library source code listed as a model by the AI-BOM step
- FP vllm C01 `opt/venv/lib/python3.12/site-packages/transformers/models/wav2vec2/modeling_flax_wav2vec2.py#L1069`: line of library source code listed as a model by the AI-BOM step
- FP vllm C01 `opt/venv/lib/python3.12/site-packages/transformers/models/yolos/modeling_yolos.py#L645`: line of library source code listed as a model by the AI-BOM step
- FP vllm C03 `opt/uv/python/cpython-3.12.12-linux-x86_64-gnu/lib/tcl9.0/encoding/cp874.enc`: Tcl text encoding table and not a model
- FP vllm C03 `opt/uv/python/cpython-3.12.12-linux-x86_64-gnu/lib/tcl9.0/encoding/shiftjis.enc`: Tcl text encoding table and not a model
- FP vllm C12 `pypi:torchaudio`: generic BSD License label matches the declared BSD-2-Clause
- FP vllm C16 `opt/uv/python/cpython-3.12.12-linux-x86_64-gnu/lib/python3.12/lib2to3/Grammar3.12.12.final.0.pickle`: Python grammar cache and not a model

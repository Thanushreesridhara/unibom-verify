"""Real-artifact evaluation: public container images, each with one small real model added by us.

Written before the tag rules-frozen-v5; images (by digest) and model files (by revision or digest) were chosen from
registry metadata only.

    python -m scripts.real_images tools                 # network: installs cdxgen and aisbom-cli under data/real/tools
    python -m scripts.real_images prepare llamacpp      # network: builds the bundle, does NOT run UniBOM
    python -m scripts.real_images prepare onnxruntime
    python -m scripts.real_images prepare ollama
    python -m scripts.real_images prepare vllm          # optional: dropped if not unpacked by Sat 12 Dec 10:00 Berlin
    python -m scripts.real_images prepare drift-base    # network: SBOM of the older onnxruntime image
    python -m scripts.real_images run                   # ONCE, after the freeze: verify, drift, mutations, audit sample
    python -m scripts.real_images report                # after the verdict column of the audit CSV is filled in
    python -m scripts.real_images owasp FILE.json       # separate check of one OWASP AIBOM Generator output

BOMs: SBOM from Syft, CBOM from CBOMkit-theia, AI-BOM from cdxgen (`aibom`); if cdxgen lists no entry for the model,
from aisbom-cli; if that fails too, from the minimal generator in this file. The tool used is recorded per target.
The third-party AI-BOMs use their own property names, so `adapt_cdxgen` / `adapt_aisbom` translate them; the
adapters copy claims and add none.

This is a case study of a few images, not a prevalence estimate. Because the BOMs come from the same artifacts they
mostly agree with them by construction: the audit measures false positives only, no recall and no real-world
precision. The drift test takes its ground truth from package-manager metadata, so it tests plumbing. The mutation
tests edit real BOMs or files, so they are semi-synthetic. For each added model file the results also record whether
UniBOM recognised it, so that detection gaps are visible.

Nothing from an image or model is executed: containers are created but never started, links and device nodes are not
extracted, model files are never loaded, and the third-party tools run without network access on read-only mounts.
The Ollama model is not pulled with Ollama: its manifest and blobs are downloaded from the registry into the layout
Ollama uses.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from collections import Counter
from datetime import datetime, timezone
from email.parser import Parser
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from scripts.stats import wilson  # noqa: E402

HF = "https://huggingface.co"
OLLAMA = "https://registry.ollama.ai/v2/library/smollm2"
OLLAMA_STORE = "root/.ollama/models"
OLLAMA_BLOBS = [   # layers of smollm2:135m; the digest is also the checksum
    "f535f83ec568d040f88ddc04a199fa6da90923bbb41d4dcaed02caa924d6ef57",   # model (GGUF)
    "b0f58c4c1a3ca56f34a7673b353d7d09b773a1abce00451a58d5ebd2541331cf",   # config
    "fbacade46b4da804e0398c339c64b944d4b954452adf77cf050b49420116129e",   # system prompt
    "d502d55c1d609104ae6127aee92eb940e51e15c56dfb26dbd067e2771ee746f1",   # template
    "58d1e17ffe5109a7ae296caafcadfdbe6a7d176f0bc4ab01e12a689b0499d8bd",   # licence
    "f02dd72bb2423204352eabc5637b44d79d17f109fdb510a7c51455892aa2d216",   # parameters
]
SMOL = f"{HF}/HuggingFaceTB/SmolLM2-135M-Instruct/resolve/12fd25f77366fa6b3b4b768ec3050bf629380bac"
SMOL_DIR = "opt/models/SmolLM2-135M-Instruct"


def _file(path: str, url: str, sha: str | None = None) -> dict:
    return {"path": path, "url": url, "sha256": sha}      # without a digest the pinned revision in the URL fixes it


TARGETS = {   # amd64 manifests and model files, looked up 2026-12-10
    "llamacpp": {
        "image": "ghcr.io/ggml-org/llama.cpp@sha256:e36f75e3d26605eb046942c5b1c3fff9d589664b2935e07f0c775d0792ca8be5",
        "model": "opt/models/SmolLM2-135M-Instruct-Q4_K_M.gguf",
        "files": [_file("opt/models/SmolLM2-135M-Instruct-Q4_K_M.gguf",
                        f"{HF}/bartowski/SmolLM2-135M-Instruct-GGUF/resolve/"
                        "09816acd5d99df7be770d85ea30822623dab342c/SmolLM2-135M-Instruct-Q4_K_M.gguf",
                        "2e8040ceae7815abe0dcb3540b9995eaa1fa0d2ca9e797d0a635ae4433c68c2d")],
    },
    "onnxruntime": {   # Microsoft's ONNX Runtime server, v1.0.0 (old and no longer maintained)
        "image": "mcr.microsoft.com/onnxruntime/server@sha256:a23da0977bbc4aca4d3de56ad648ebde86031e61d7a3b7cbe1daaebbc7f6ad3d",
        "model": "opt/models/model.onnx",
        "files": [_file("opt/models/model.onnx",
                        f"{HF}/sentence-transformers/all-MiniLM-L6-v2/resolve/"
                        "1110a243fdf4706b3f48f1d95db1a4f5529b4d41/onnx/model.onnx",
                        "6fd5d72fe4589f189f8ebc006442dbb529bb7ce38f8082112682524616046452")],
    },
    "ollama": {        # ollama/ollama:0.40.20 with smollm2:135m
        "image": "ollama/ollama@sha256:3c6df8382d646040d929f4cf11538e67e6e53f31f0a1cdfdf1c4dcbaa2b7aaf8",
        "model": f"{OLLAMA_STORE}/blobs/sha256-{OLLAMA_BLOBS[0]}",
        "files": [_file(f"{OLLAMA_STORE}/manifests/registry.ollama.ai/library/smollm2/135m", f"{OLLAMA}/manifests/135m",
                        "9077fe9d2ae1a4a41a868836b56b8163731a8fe16621397028c2c76f838c6907")] +
                 [_file(f"{OLLAMA_STORE}/blobs/sha256-{d}", f"{OLLAMA}/blobs/sha256:{d}", d) for d in OLLAMA_BLOBS],
    },
    "vllm": {          # vllm/vllm-openai-cpu:v0.16.0, the smallest release tag found; safetensors model
        "image": "vllm/vllm-openai-cpu@sha256:db0fb9e4cb8068304a06291ca47f1bc033e51f76d676ae9e835393bb1d04e398",
        "model": f"{SMOL_DIR}/model.safetensors",
        "files": [_file(f"{SMOL_DIR}/model.safetensors", f"{SMOL}/model.safetensors",
                        "5af571cbf074e6d21a03528d2330792e532ca608f24ac70a143f6b369968ab8c"),
                  _file(f"{SMOL_DIR}/config.json", f"{SMOL}/config.json"),
                  _file(f"{SMOL_DIR}/tokenizer_config.json", f"{SMOL}/tokenizer_config.json")],
    },
}
OPTIONAL = {"vllm"}
# drift: the SBOM of v0.5.1 is verified against the filesystem of v1.0.0 (the onnxruntime target)
DRIFT_BASE = "mcr.microsoft.com/onnxruntime/server@sha256:7c1a6772f5a19e8c0bee16ebd0d5fc1d31c31b5d27dffe69957465044b830c70"
DRIFT_TARGET = "onnxruntime"
THEIA = "ghcr.io/cbomkit/cbomkit-theia:latest"
CDXGEN_VERSION, AISBOM_VERSION = "13.9.0", "1.8.1"
WORK = ROOT / "data/real/images"                      # gitignored
TOOLS = ROOT / "data/real/tools"
OUT = ROOT / "results/v5"
FREEZE_TAG = "rules-frozen-v5"
REF_DATE = datetime(2026, 12, 10, tzinfo=timezone.utc)
SAMPLE, SEED = 30, 7
# Not audited: C15 is informational; C08 only says which optional fields the generated AI-BOM does not fill in.
NOT_AUDITED = {"C08", "C15"}
MODEL_FORMATS = {".gguf": "gguf", ".safetensors": "safetensors", ".onnx": "onnx", ".tflite": "tflite",
                 ".pt": "pickle", ".pth": "pickle", ".pkl": "pickle", ".ckpt": "pickle"}
MAX_FILES, MAX_BYTES = 500_000, 30 * 1024 ** 3        # fail-closed quotas for an exported image
FIELDS = ["id", "image", "class", "status", "subject", "message", "stratum_size", "verdict", "cause"]
MUTATION_CONFIG = "etc/zz-unibom-mutation/tls.conf"
RUNTIME_LIBS = ["onnxruntime", "llama-cpp-python", "libgomp1", "libstdc++6", "libssl3", "libssl1.0.0", "libc6"]


def sh(*cmd: str) -> str:
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode:
        sys.exit(f"command failed ({r.returncode}): {' '.join(cmd)}\n{r.stderr[-2000:]}")
    return r.stdout


def sha256(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def extract(tar: Path, rootfs: Path) -> dict:
    """Extract regular files and directories only."""
    rootfs.mkdir(parents=True)
    files = size = skipped = 0
    with tarfile.open(tar) as tf:
        for m in tf:
            if not (m.isfile() or m.isdir()):
                skipped += 1
                continue
            files += m.isfile()
            size += m.size if m.isfile() else 0
            if files > MAX_FILES or size > MAX_BYTES:
                sys.exit("quota exceeded while extracting the image")
            try:
                tf.extract(m, rootfs, filter="data")      # refuses paths that leave rootfs
            except tarfile.FilterError:
                skipped += 1
    return {"files": files, "bytes": size, "links_and_special_entries_skipped": skipped}


def export_image(ref: str, rootfs: Path) -> dict:
    tar = rootfs.parent / "export.tar"
    rootfs.parent.mkdir(parents=True, exist_ok=True)
    sh("docker", "pull", "--platform", "linux/amd64", ref)
    container = sh("docker", "create", "--platform", "linux/amd64", ref, "never-started").strip()
    try:
        sh("docker", "export", "-o", str(tar), container)
    finally:
        sh("docker", "rm", container)
    info = extract(tar, rootfs)
    tar.unlink()
    return info


def syft_sbom(rootfs: Path) -> str:
    return sh("syft", f"dir:{rootfs}", "-o", "cyclonedx-json@1.6", "-q")


def syft_version() -> str:
    return sh("syft", "version").split("Version:")[1].split()[0]


# ------------------------------------------------------------------------------- AI-BOM
def wrap_aibom(components: list, generator: str) -> dict:
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"properties": [{"name": "unibom:generator", "value": generator}]},
            "components": components}


def make_aibom(rootfs: Path) -> dict:
    """Minimal AI-BOM: one entry per model-like file (by extension), with digest, size and format. Nothing else is claimed."""
    components = []
    for p in sorted(rootfs.rglob("*")):
        if p.is_symlink() or not p.is_file():
            continue
        rel = p.relative_to(rootfs)
        if {"site-packages", "dist-packages"} & set(rel.parts):
            continue
        fmt = MODEL_FORMATS.get(p.suffix.lower()) or ("pickle" if p.name == "pytorch_model.bin" else None)
        if not fmt:
            continue
        components.append({"type": "machine-learning-model", "name": p.name, "bom-ref": rel.as_posix(),
                           "hashes": [{"alg": "SHA-256", "content": sha256(p)}],
                           "properties": [{"name": "unibom:file", "value": rel.as_posix()},
                                          {"name": "unibom:format", "value": fmt},
                                          {"name": "unibom:size", "value": str(p.stat().st_size)}]})
    return wrap_aibom(components, "scripts/real_images.py: minimal AI-BOM built from model files; not a third-party BOM")


def _props(c: dict) -> dict:
    return {p.get("name"): p.get("value") for p in c.get("properties", []) or []}


def _translated(c: dict, claims: dict) -> dict:
    extra = [{"name": k, "value": str(v)} for k, v in claims.items() if v]
    return {**c, "properties": (c.get("properties") or []) + extra}


def adapt_cdxgen(doc: dict) -> list[dict]:
    """cdxgen model entries, located by evidence.occurrences; a digest on the matching file entry is carried over."""
    comps = doc.get("components", []) or []
    where = lambda c: next((o.get("location") for o in (c.get("evidence") or {}).get("occurrences", []) or []
                            if o.get("location")), None)
    file_hashes = {where(c): c["hashes"] for c in comps if c.get("type") == "file" and c.get("hashes") and where(c)}
    out = []
    for c in comps:
        loc = where(c)
        if c.get("type") != "machine-learning-model" or not loc:
            continue
        p = _props(c)
        if not c.get("hashes") and loc in file_hashes:
            c = {**c, "hashes": file_hashes[loc]}
        out.append(_translated(c, {"unibom:file": loc.lstrip("/"), "unibom:format": p.get("cdx:ai:artifactFormat"),
                                   "unibom:runtime": p.get("cdx:ai:runtime"),
                                   "unibom:tokenizer": p.get("cdx:gguf:tokenizerModel")}))
    return out


def adapt_aisbom(doc: dict) -> list[dict]:
    """aisbom-cli names each model entry after its path relative to the scanned directory."""
    out = []
    for c in doc.get("components", []) or []:
        if c.get("type") != "machine-learning-model":
            continue
        p = _props(c)
        out.append(_translated(c, {"unibom:file": c.get("name", "").lstrip("/"), "unibom:format": p.get("aisbom:format"),
                                   "unibom:architecture": p.get("aisbom:gguf:architecture"),
                                   "unibom:chat_template_sha256": p.get("aisbom:gguf:chat_template_sha256")}))
    return out


def run_tool(image: str, mounts: list[tuple[Path, str, bool]], env: dict, cmd: list[str], timeout=1800) -> str | None:
    """Run a third-party tool in a container without network. Returns None on success, else a short reason."""
    name = f"unibom-tool-{os.getpid()}-{random.randrange(10 ** 9)}"
    args = ["docker", "run", "--rm", "--name", name, "--network", "none", "--user", f"{os.getuid()}:{os.getgid()}"]
    for src, dst, readonly in mounts:
        args += ["--mount", f"type=bind,source={src.resolve()},target={dst}" + (",readonly" if readonly else "")]
    for k, v in {"HOME": "/tmp", **env}.items():
        args += ["-e", f"{k}={v}"]
    try:
        r = subprocess.run(args + [image, *cmd], capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)
        return f"timed out after {timeout} s"
    return None if r.returncode == 0 else f"exit {r.returncode}: {(r.stderr or r.stdout)[-300:]}"


def third_party_aibom(rootfs: Path, model_rel: str) -> tuple[dict, dict]:
    """cdxgen, then aisbom-cli, then the minimal generator. A tool counts only if it lists the added model."""
    attempts = {}
    chain = [
        (f"cdxgen {CDXGEN_VERSION} (aibom)", adapt_cdxgen, "node:24-alpine", TOOLS / "cdxgen", {},
         ["/tool/node_modules/.bin/aibom", "/scan", "-o", "/out/bom.json", "--no-install-deps", "--spec-version", "1.6"]),
        (f"aisbom-cli {AISBOM_VERSION}", adapt_aisbom, "python:3.12-slim", TOOLS / "aisbom",
         {"PYTHONPATH": "/tool", "AISBOM_NO_TELEMETRY": "1"},
         ["python", "-m", "aisbom.cli", "scan", "/scan", "--output", "/out/bom.json", "--no-fail-on-risk"]),
    ]
    for name, adapt, image, tool, env, cmd in chain:
        with tempfile.TemporaryDirectory() as td:
            err = run_tool(image, [(tool, "/tool", True), (rootfs, "/scan", True), (Path(td), "/out", False)], env, cmd)
            out = Path(td) / "bom.json"
            if err or not out.is_file():
                attempts[name] = err or "no output file"
                continue
            raw = json.loads(out.read_text())
        comps = adapt(raw)
        if any(_props(c).get("unibom:file") == model_rel for c in comps):
            return wrap_aibom(comps, name), {"tool": name, "failed_first": attempts}
        attempts[name] = "ran, but lists no model entry for the added file"
    return make_aibom(rootfs), {"tool": "minimal generator (ours, not third party)", "failed_first": attempts}


# ------------------------------------------------------------------------------- preparation
def tools() -> None:
    for name, image, cmd in (
            ("cdxgen", "node:24-alpine", ["npm", "install", "--ignore-scripts", "--no-audit", "--no-fund",
                                          "--omit=optional", "--prefix", "/tool", f"@cdxgen/cdxgen@{CDXGEN_VERSION}"]),
            ("aisbom", "python:3.12-slim", ["pip", "install", "--no-cache-dir", "--only-binary=:all:", "--target",
                                            "/tool", f"aisbom-cli=={AISBOM_VERSION}"])):
        d = TOOLS / name
        if d.exists():
            print(f"{d} exists, keeping it")
            continue
        d.mkdir(parents=True)
        sh("docker", "run", "--rm", "--user", f"{os.getuid()}:{os.getgid()}", "-e", "HOME=/tmp",
           "--mount", f"type=bind,source={d.resolve()},target=/tool", image, *cmd)
        print(f"installed {name} into {d}")


def add_files(files: list[dict], download: Path, rootfs: Path) -> list[dict]:
    """Download each file into its own fresh directory, check the digest, then copy it into the root filesystem."""
    download.mkdir(parents=True)
    added = []
    for i, f in enumerate(files):
        tmp = download / str(i)
        sh("curl", "-fsSL", "-H", "Accept: application/vnd.docker.distribution.manifest.v2+json, */*",
           "-o", str(tmp), f["url"])
        digest = sha256(tmp)
        if f["sha256"] and digest != f["sha256"]:
            sys.exit(f"refusing: {f['url']} does not have the pinned SHA-256")
        (rootfs / f["path"]).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(tmp, rootfs / f["path"])
        added.append({"path": f["path"], "url": f["url"], "sha256": digest})
    return added


def prepare(name: str) -> None:
    work = WORK / name
    if (work / "provenance.json").exists():
        sys.exit(f"refusing: {work} is already prepared (delete it by hand to prepare again)")
    if name == "drift-base":
        info = {"image": DRIFT_BASE, "unpack": export_image(DRIFT_BASE, work / "rootfs"), "syft": syft_version()}
        (work / "sbom.cdx.json").write_text(syft_sbom(work / "rootfs"))
        (work / "provenance.json").write_text(json.dumps(info, indent=1))
        print(json.dumps(info, indent=1))
        return
    if not (TOOLS / "cdxgen").exists() or not (TOOLS / "aisbom").exists():
        sys.exit("run `python -m scripts.real_images tools` first")
    t = TARGETS[name]
    bundle = work / "bundle"
    rootfs = bundle / "rootfs"
    info = {"image": t["image"], "unpack": export_image(t["image"], rootfs)}

    info["model"] = {"path": t["model"], "added_by": "us, not part of the image",
                     "files": add_files(t["files"], work / "download", rootfs)}

    bom = bundle / "bom"
    bom.mkdir()
    (bom / "sbom.cdx.json").write_text(syft_sbom(rootfs))
    sh("docker", "pull", THEIA)
    (bom / "cbom.cdx.json").write_text(sh("docker", "run", "--rm", "--network", "none", "--mount",
                                          f"type=bind,source={rootfs.resolve()},target=/scan,readonly",
                                          THEIA, "dir", "/scan", "--spec-version", "1.6"))
    aibom, source = third_party_aibom(rootfs, t["model"])
    (bom / "aibom.cdx.json").write_text(json.dumps(aibom, indent=1))
    info["bom_tools"] = {"sbom": f"syft {syft_version()}",
                         "cbom": "cbomkit-theia " + sh("docker", "image", "inspect", THEIA, "--format", "{{.Id}}").strip(),
                         "aibom": source}
    info["components"] = {n: len(json.loads((bom / f"{n}.cdx.json").read_text()).get("components", []) or [])
                          for n in ("sbom", "cbom", "aibom")}
    (work / "provenance.json").write_text(json.dumps(info, indent=1))
    print(json.dumps(info, indent=1))


# ------------------------------------------------------------------------------- drift and mutations
def installed_packages(rootfs: Path) -> dict[str, set[str]]:
    """{"deb:name" | "pypi:name": versions}, read directly from dpkg and pip metadata (independent of UniBOM)."""
    out: dict[str, set[str]] = {}
    status = rootfs / "var/lib/dpkg/status"
    if status.is_file():
        for para in status.read_text(errors="replace").split("\n\n"):
            m = Parser().parsestr(para.strip())
            if m["Package"] and m["Version"] and (m["Status"] or "").split()[-1:] == ["installed"]:
                out.setdefault(f"deb:{m['Package'].lower()}", set()).add(m["Version"])
    for meta in rootfs.rglob("METADATA"):
        if meta.parent.name.endswith(".dist-info") and meta.is_file() and not meta.is_symlink():
            m = Parser().parsestr(meta.read_text(errors="replace"))
            if m["Name"] and m["Version"]:
                key = "pypi:" + re.sub(r"[-_.]+", "-", m["Name"].lower())
                out.setdefault(key, set()).add(m["Version"])
    return out


def drift_truth(old: dict, new: dict) -> set[tuple[str, str]]:
    """Findings expected when the SBOM of `old` is checked against the filesystem of `new`."""
    return ({("C01", k) for k in old.keys() - new.keys()} | {("C03", k) for k in new.keys() - old.keys()} |
            {("C02", k) for k in old.keys() & new.keys() if old[k] != new[k]})


def verify_with(rootfs: Path, boms: dict[str, dict]):
    """Run UniBOM on a temporary bundle: the given BOMs beside a link to an existing rootfs."""
    from unibom.verify import verify
    with tempfile.TemporaryDirectory() as td:
        (Path(td) / "rootfs").symlink_to(rootfs.resolve())
        (Path(td) / "bom").mkdir()
        for name, doc in boms.items():
            (Path(td) / "bom" / f"{name}.cdx.json").write_text(json.dumps(doc))
        return verify(Path(td), None, REF_DATE).findings


def drift() -> dict:
    base, rootfs = WORK / "drift-base", WORK / DRIFT_TARGET / "bundle/rootfs"
    expected = drift_truth(installed_packages(base / "rootfs"), installed_packages(rootfs))
    findings = verify_with(rootfs, {"sbom": json.loads((base / "sbom.cdx.json").read_text())})
    got = {f.key() for f in findings
           if f.cls in {"C01", "C02", "C03"} and f.status != "UNVERIFIABLE" and f.subject.startswith(("deb:", "pypi:"))}
    return {"base": DRIFT_BASE, "target": TARGETS[DRIFT_TARGET]["image"], "expected": len(expected),
            "matched": len(expected & got), "missed": sorted(expected - got), "unexpected": sorted(got - expected)}


def mutate_drop_runtime(boms: dict, packages: dict):
    declared = {c.get("name") for c in boms["sbom"].get("components", [])}
    for lib in RUNTIME_LIBS:
        key = next((k for k in (f"deb:{lib}", f"pypi:{lib}") if k in packages), None)
        if key and lib in declared:
            boms["sbom"]["components"] = [c for c in boms["sbom"]["components"] if c.get("name") != lib]
            return ("C03", key), f"removed {lib} from the SBOM"
    return None, "no runtime library found in both the SBOM and the package metadata"


def mutate_hash(boms: dict, model_rel: str):
    for c in boms["aibom"].get("components", []):
        if _props(c).get("unibom:file") == model_rel:
            old = next((h["content"] for h in c.get("hashes", []) if h.get("alg") == "SHA-256"), "0" * 64)
            c["hashes"] = [{"alg": "SHA-256", "content": ("0" if old[0] != "0" else "1") + old[1:]}]
            return ("C10", model_rel), "changed one character of the model's SHA-256 in the AI-BOM"
    return None, "no AI-BOM entry for the model"


def mutations(name: str) -> list[dict]:
    bundle = WORK / name / "bundle"
    rootfs = bundle / "rootfs"
    load = lambda: {n: json.loads((bundle / "bom" / f"{n}.cdx.json").read_text()) for n in ("sbom", "cbom", "aibom")}
    before = {f.key() for f in verify_with(rootfs, load())}
    model_rel = json.loads((WORK / name / "provenance.json").read_text())["model"]["path"]
    results = []

    def record(mid, expected, what, boms):
        if expected is None:
            results.append({"image": name, "id": mid, "change": what, "outcome": "not applicable"})
            return
        new = {f.key() for f in verify_with(rootfs, boms)} - before
        results.append({"image": name, "id": mid, "change": what, "expected": list(expected),
                        "outcome": "detected" if expected in new else
                        "already reported before the change" if expected in before else "missed"})

    boms = load()
    record("M1", *mutate_drop_runtime(boms, installed_packages(rootfs)), boms)
    boms = load()
    record("M2", *mutate_hash(boms, model_rel), boms)
    conf = rootfs / MUTATION_CONFIG
    conf.parent.mkdir(parents=True)
    try:
        conf.write_text("tls_min_version = 1.0\n")
        record("M3", ("C05", f"{MUTATION_CONFIG}:tls_min_version"), "added a config file that allows TLS 1.0", load())
    finally:
        shutil.rmtree(conf.parent)
    return results


# ------------------------------------------------------------------------------- run and audit
def audit_sample(findings: list[dict]) -> list[dict]:
    """A seeded sample of the auditable findings, stratified by (image, class); all of them if at most SAMPLE.

    Every stratum gets one row first (a random SAMPLE of the strata if there are more), the rest go one at a time
    to whichever stratum has the smallest sampled share.
    """
    pool = sorted((f for f in findings if f["status"] != "UNVERIFIABLE" and f["class"] not in NOT_AUDITED),
                  key=lambda f: (f["image"], f["class"], f["subject"]))
    strata: dict[tuple, list] = {}
    for f in pool:
        strata.setdefault((f["image"], f["class"]), []).append(f)
    rng = random.Random(SEED)
    keys = sorted(strata)
    if len(keys) > SAMPLE:
        keys = sorted(rng.sample(keys, SAMPLE))
    quota = {k: 1 for k in keys}
    while sum(quota.values()) < min(SAMPLE, sum(len(strata[k]) for k in keys)):
        k = min((k for k in keys if quota[k] < len(strata[k])), key=lambda k: (quota[k] / len(strata[k]), k))
        quota[k] += 1
    rows = [{**f, "stratum_size": len(strata[k])} for k in keys for f in rng.sample(strata[k], quota[k])]
    rows.sort(key=lambda f: (f["image"], f["class"], f["subject"]))
    return [{"id": i, **f, "verdict": "", "cause": ""} for i, f in enumerate(rows, 1)]


def check_frozen() -> str:
    git = lambda *a: subprocess.run(["git", *a], capture_output=True, text=True, cwd=ROOT)
    tag = git("rev-parse", "-q", "--verify", f"refs/tags/{FREEZE_TAG}")
    if tag.returncode:
        sys.exit(f"refusing: git tag {FREEZE_TAG} does not exist")
    if git("merge-base", "--is-ancestor", FREEZE_TAG, "HEAD").returncode:
        sys.exit(f"refusing: {FREEZE_TAG} is not an ancestor of HEAD")
    if git("diff", "--quiet", FREEZE_TAG, "--", "unibom", "scripts/real_images.py").returncode:
        sys.exit(f"refusing: unibom/ or this script changed since {FREEZE_TAG}")
    return git("rev-parse", f"{FREEZE_TAG}^{{commit}}").stdout.strip()


def recognised(work: Path, evidence) -> dict:
    """For each file we added: the model format UniBOM saw in it, or None if it did not treat it as a model."""
    models = {m.path: m.fmt for m in evidence.models}
    added = json.loads((work / "provenance.json").read_text())["model"].get("files", [])
    return {f["path"]: models.get(f["path"]) for f in added}


def run() -> None:
    commit = check_frozen()
    if (OUT / "real_images.json").exists():
        sys.exit("refusing: the real images were already evaluated (run-once rule)")
    ready = {n for n in [*TARGETS, "drift-base"] if (WORK / n / "provenance.json").is_file()}
    missing = [n for n in [*TARGETS, "drift-base"] if n not in ready and n not in OPTIONAL]
    if missing:
        sys.exit(f"prepare these first: {', '.join(missing)}")
    from unibom.extract import scan
    from unibom.verify import verify

    tested = [n for n in TARGETS if n in ready]
    res, findings = {"rules_frozen_commit": commit, "not_tested": [n for n in TARGETS if n not in ready], "images": {}}, []
    for name in tested:
        rep = verify(WORK / name / "bundle", None, REF_DATE)
        res["images"][name] = {"provenance": json.loads((WORK / name / "provenance.json").read_text()),
                               "verify_s": round(rep.runtime_s, 2), "summary": rep.summary(),
                               "by_class": dict(sorted(Counter(f"{f.cls} {f.status}" for f in rep.findings).items())),
                               "added_files": recognised(WORK / name, scan(WORK / name / "bundle/rootfs"))}
        findings += [{"image": name, "class": f.cls, "status": f.status, "subject": f.subject, "message": f.message}
                     for f in rep.findings]
    sample = audit_sample(findings)
    res["findings_total"], res["audit_sample_size"] = len(findings), len(sample)
    res["findings"] = findings
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "real_images.json").write_text(json.dumps(res, indent=1))      # written first: the run now counts as done
    with (OUT / "real_images_audit.csv").open("w", newline="") as fh:
        w = csv.DictWriter(fh, FIELDS)
        w.writeheader()
        w.writerows(sample)
    extra = {"drift": drift(), "mutations": [m for name in tested for m in mutations(name)]}
    (OUT / "real_drift_mutations.json").write_text(json.dumps(extra, indent=1))
    print(json.dumps({n: v["summary"] for n, v in res["images"].items()}, indent=1))
    print(json.dumps(extra, indent=1))
    print(f"audit: fill the verdict (TP or FP) and cause columns of {OUT / 'real_images_audit.csv'}")


def summarise(rows: list[dict]) -> str:
    bad = [r["id"] for r in rows if r["verdict"].strip().upper() not in {"TP", "FP"}]
    if bad:
        raise ValueError(f"rows without a TP / FP verdict: {', '.join(map(str, bad))}")
    n = len(rows)
    is_fp = lambda r: r["verdict"].strip().upper() == "FP"
    fp = [r for r in rows if is_fp(r)]
    lo, hi = wilson(len(fp), n) if n else (0.0, 0.0)
    strata: dict[tuple, list] = {}
    for r in rows:
        strata.setdefault((r["image"], r["class"]), []).append(r)
    total = sum(int(s[0]["stratum_size"]) for s in strata.values())
    weighted = sum(int(s[0]["stratum_size"]) * sum(map(is_fp, s)) / len(s) for s in strata.values()) / total if total else 0
    images = len({r["image"] for r in rows})
    lines = [f"# Real artifacts: manual audit of findings on {images} container images", "",
             "Audited by one author, not blinded. BOMs were generated by tools from the same artifacts, so this measures",
             "false positives only; it says nothing about recall, real-world precision or vendor BOMs. C08 and C15 findings",
             "and UNVERIFIABLE findings are not audited. The sample is stratified by image and class.", "",
             f"Audited findings: {n}. False positives: {len(fp)}" +
             (f" ({100 * len(fp) / n:.0f}%, 95% Wilson interval {100 * lo:.0f}-{100 * hi:.0f}%)." if n else "."),
             f"Weighted by stratum size (the audited strata hold {total} findings): {100 * weighted:.0f}% false positives.", "",
             "| Class | Audited | False positives |", "|---|---|---|"]
    for c in sorted({r["class"] for r in rows}):
        lines.append(f"| {c} | {sum(r['class'] == c for r in rows)} | {sum(r['class'] == c for r in fp)} |")
    lines += ["", "## False positives and their causes", ""]
    lines += [f"- {r['image']} {r['class']} `{r['subject']}`: {r['cause']}" for r in fp] or ["none"]
    return "\n".join(lines) + "\n"


def report() -> None:
    with (OUT / "real_images_audit.csv").open(newline="") as fh:
        rows = list(csv.DictReader(fh))
    try:
        text = summarise(rows)
    except ValueError as e:
        sys.exit(str(e))
    (OUT / "real_images_audit.md").write_text(text)
    print(text)


# ------------------------------------------------------------------------------- OWASP AIBOM Generator
def owasp(path: Path) -> None:
    """Compare the claims in an OWASP AIBOM Generator output for the MiniLM model with the file we downloaded.

    Generate it first, in a checkout of GenAI-Security-Project/aibom-generator:
        python3 -m src.cli sentence-transformers/all-MiniLM-L6-v2
    or with the project's web tool. UniBOM's rules are not involved.
    """
    doc = json.loads(path.read_text())
    digest = TARGETS["onnxruntime"]["model_sha256"]
    comps = list(doc.get("components", []) or [])
    if doc.get("metadata", {}).get("component"):
        comps.append(doc["metadata"]["component"])
    lines = ["# OWASP AIBOM Generator output vs the downloaded model file", "",
             f"Input: `{path.name}`. Downloaded file: `onnx/model.onnx`, SHA-256 `{digest}`.", "",
             "| Entry | Type | Version | Licences | SHA-256 claims | One of them is the downloaded file |", "|---|---|---|---|---|---|"]
    for c in comps:
        hashes = [h.get("content", "").lower() for h in c.get("hashes", []) or [] if h.get("alg") == "SHA-256"]
        lic = [x.get("license", {}).get("id") or x.get("license", {}).get("name") or x.get("expression", "")
               for x in c.get("licenses", []) or []]
        match = "yes" if digest in hashes else "no" if hashes else "no digest given"
        lines.append(f"| {c.get('name', '-')} | {c.get('type', '-')} | {c.get('version') or '-'} | "
                     f"{', '.join(lic) or '-'} | {len(hashes)} | {match} |")
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "owasp_aibom_check.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("tools")
    sub.add_parser("prepare").add_argument("name", choices=[*TARGETS, "drift-base"])
    sub.add_parser("run")
    sub.add_parser("report")
    sub.add_parser("owasp").add_argument("file", type=Path)
    a = ap.parse_args()
    {"tools": tools, "prepare": lambda: prepare(a.name), "run": run, "report": report,
     "owasp": lambda: owasp(a.file)}[a.cmd]()


if __name__ == "__main__":
    main()

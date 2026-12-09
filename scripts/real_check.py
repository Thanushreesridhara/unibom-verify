"""Real-artifact check: does extraction work on real files? (It does NOT measure detection rates.)

Part 1: three small public models (GGUF, safetensors, ONNX) from Hugging Face; UniBOM's extractor vs sha256sum, os.stat
        and the official library readers (gguf, safetensors, onnx). No model is loaded with pickle/torch.
Part 2: `docker export` of python:3.12-slim; UniBOM software extractor vs Syft package inventory.

    python scripts/real_check.py            # writes results/real_check.md and results/real_check.json
Downloads go to data/real/ (gitignored).
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from bench.baselines import _inventory  # noqa: E402
from unibom.extract import Evidence, _read_model, extract_software  # noqa: E402
from unibom.normalize import norm_name, versions_equal  # noqa: E402

DATA = ROOT / "data" / "real"
MODELS = [  # (repo, file, expected format)
    ("ggml-org/tiny-llamas", "stories15M-q8_0.gguf", "gguf"),
    ("sentence-transformers/all-MiniLM-L6-v2", "model.safetensors", "safetensors"),
    ("sentence-transformers/all-MiniLM-L6-v2", "onnx/model_qint8_avx512.onnx", "onnx"),
]


def sha256sum(p: Path) -> str:
    return subprocess.run(["sha256sum", str(p)], capture_output=True, text=True, check=True).stdout.split()[0]


def official_meta(p: Path, fmt: str) -> dict:
    """Metadata via the official library readers, independent of UniBOM's extractor code path."""
    if fmt == "gguf":
        from gguf import GGUFReader
        r = GGUFReader(str(p))
        f = r.fields.get("general.architecture")
        arch = bytes(f.parts[f.data[0]]).decode() if f else None
        return {"architecture": arch, "n_tensors": len(r.tensors)}
    if fmt == "safetensors":
        from safetensors import safe_open
        with safe_open(str(p), framework="np") as fh:
            return {"n_tensors": len(list(fh.keys())), "metadata": fh.metadata() or {}}
    if fmt == "onnx":
        import onnx
        m = onnx.load(str(p), load_external_data=False)
        return {"producer": m.producer_name, "n_nodes": len(m.graph.node), "metadata": {kv.key: kv.value for kv in m.metadata_props}}
    return {}


def part1():
    from huggingface_hub import HfApi, hf_hub_download
    api = HfApi()
    rows = []
    for repo, fname, fmt in MODELS:
        p = Path(hf_hub_download(repo, fname, local_dir=DATA / "models" / repo.replace("/", "__")))
        info = api.model_info(repo)
        card_lic = info.card_data.license if info.card_data and info.card_data.license else None
        ev = _read_model(p.parent, p)
        off = official_meta(p, fmt)
        row = {
            "repo": repo, "file": fname, "size_bytes": p.stat().st_size,
            "sha256_ok": ev.sha256 == sha256sum(p), "size_ok": ev.size == os.path.getsize(p),
            "format_ok": ev.fmt == fmt, "readable": ev.readable, "unsafe_imports": ev.unsafe,
            "hf_card_license": card_lic, "file_meta": {k: str(v)[:60] for k, v in ev.meta.items()}, "official": off,
        }
        if fmt == "gguf":
            row["architecture_ok"] = ev.meta.get("general.architecture") == off.get("architecture")
        row["license_in_file"] = bool(ev.meta.get("general.license") or ev.meta.get("license"))
        rows.append(row)
    return rows


def part2():
    rootfs = DATA / "rootfs"
    if rootfs.exists():
        shutil.rmtree(rootfs)
    rootfs.mkdir(parents=True)
    cid = subprocess.run(["docker", "create", "python:3.12-slim"], capture_output=True, text=True, check=True).stdout.strip()
    try:
        exp = subprocess.Popen(["docker", "export", cid], stdout=subprocess.PIPE)
        subprocess.run(["tar", "-x", "-C", str(rootfs), "--exclude=dev/*", "--no-same-owner", "--no-same-permissions"],
                       stdin=exp.stdout, capture_output=True)
        exp.wait()
    finally:
        subprocess.run(["docker", "rm", cid], capture_output=True)
    ev = Evidence()
    extract_software(rootfs, ev)
    ours = {(p.eco, norm_name(p.name)): p.version for p in ev.packages}
    out = subprocess.run(["syft", f"dir:{rootfs}", "-o", "cyclonedx-json", "-q"], capture_output=True, text=True, timeout=900)
    syft = _inventory(json.loads(out.stdout).get("components", []), True)
    both = set(ours) & set(syft)
    ver_diff = sorted((k, ours[k], syft[k]) for k in both if not versions_equal(ours[k], syft[k], k[0]))
    return {
        "unibom_packages": len(ours), "syft_packages": len(syft), "common": len(both),
        "only_unibom": sorted(set(ours) - set(syft)), "only_syft": sorted(set(syft) - set(ours)),
        "version_disagreements": ver_diff,
        "by_eco_unibom": {e: sum(1 for k in ours if k[0] == e) for e in ("deb", "pypi")},
        "by_eco_syft": {e: sum(1 for k in syft if k[0] == e) for e in ("deb", "pypi")},
    }


def main():
    DATA.mkdir(parents=True, exist_ok=True)
    res = {"part1_models": part1(), "part2_rootfs": part2()}
    (ROOT / "results").mkdir(exist_ok=True)
    (ROOT / "results/real_check.json").write_text(json.dumps(res, indent=1, default=str))
    p2 = res["part2_rootfs"]
    L = ["# Real-artifact check", "",
         "This shows that the extractors work on real files. It does **not** measure detection rates, and nothing here",
         "transfers to the synthetic-benchmark numbers. No model was loaded with pickle or torch. All values come from",
         "`scripts/real_check.py` (`results/real_check.json`).", "", "## Part 1: public models", "",
         "| Model file | Size | sha256 matches `sha256sum` | size matches | format detected | official reader agrees | HF card licence | licence readable from file |",
         "|---|---|---|---|---|---|---|---|"]
    for r in res["part1_models"]:
        agree = r.get("architecture_ok", "n/a (no shared field)")
        L.append(f"| {r['repo']}/{r['file']} | {r['size_bytes']} | {r['sha256_ok']} | {r['size_ok']} | {r['format_ok']} | {agree} | "
                 f"{r['hf_card_license']} | {r['license_in_file']} |")
    L += ["", "Official-reader details (independent of UniBOM code): "
          + "; ".join(f"{r['file']}: {r['official']}" for r in res["part1_models"]), "",
          "## Part 2: python:3.12-slim root filesystem vs Syft", "",
          f"- UniBOM packages: {p2['unibom_packages']} (by ecosystem {p2['by_eco_unibom']}); Syft packages: {p2['syft_packages']} ({p2['by_eco_syft']})",
          f"- In both: {p2['common']}; version disagreements among those: {len(p2['version_disagreements'])}",
          f"- Only UniBOM ({len(p2['only_unibom'])}): {p2['only_unibom'][:15]}",
          f"- Only Syft ({len(p2['only_syft'])}): {p2['only_syft'][:15]}",
          f"- Version disagreements: {p2['version_disagreements'][:15]}", ""]
    (ROOT / "results/real_check.md").write_text("\n".join(L))
    print("\n".join(L))


if __name__ == "__main__":
    main()

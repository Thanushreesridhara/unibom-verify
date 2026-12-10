"""Real container-image evaluation: false-positive audit on two public images with edge-AI content.

Written before the tag rules-frozen-v4, and the images (pinned by digest below) were chosen from registry metadata only.

    python -m scripts.real_images prepare frigate      # needs Docker and network; builds the bundle, does NOT run UniBOM
    python -m scripts.real_images prepare minilm-onnx
    python -m scripts.real_images run                  # ONCE, after the freeze: verify both, draw the audit sample
    python -m scripts.real_images report               # after the verdict column of the audit CSV is filled in

Bundle per image: the exported root filesystem; an SBOM from Syft; a CBOM from CBOMkit-theia; and a minimal AI-BOM
generated HERE from the model files (not a vendor BOM). Because the BOMs come from the same image they mostly agree with
it by construction, so this measures false positives only: no recall, no real-world precision.

Nothing from an image is ever executed: the container is created but never started, only exported; symlinks, hard links
and device nodes are not extracted; model files are never loaded.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import random
import subprocess
import sys
import tarfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from scripts.stats import wilson  # noqa: E402

IMAGES = {   # amd64 manifests, looked up 2026-12-10
    "frigate": "ghcr.io/blakeblackshear/frigate@sha256:656301bd28c08f15a778f1fe37b8332e0ae8189c6311e0fcc58b1e7a8f8ab310",
    "minilm-onnx": "semitechnologies/transformers-inference@sha256:e0dd2c93e1ad319ba24dcfcecb16b3fa15c2c803516a099c25ed646432c10062",
}
THEIA = "ghcr.io/cbomkit/cbomkit-theia:latest"
WORK = ROOT / "data/real/images"                      # gitignored
OUT = ROOT / "results/v4"
FREEZE_TAG = "rules-frozen-v4"
REF_DATE = datetime(2026, 12, 10, tzinfo=timezone.utc)
SAMPLE, SEED = 30, 7
# Not audited: C15 is informational; C08 only says that the minimal AI-BOM made here lacks version, licence and source.
NOT_AUDITED = {"C08", "C15"}
MODEL_FORMATS = {".gguf": "gguf", ".safetensors": "safetensors", ".onnx": "onnx", ".tflite": "tflite",
                 ".pt": "pickle", ".pth": "pickle", ".pkl": "pickle", ".ckpt": "pickle"}
MAX_FILES, MAX_BYTES = 500_000, 30 * 1024 ** 3        # fail-closed quotas for an exported image
FIELDS = ["id", "image", "class", "status", "subject", "message", "verdict", "cause"]


def sh(*cmd: str) -> str:
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode:
        sys.exit(f"command failed ({r.returncode}): {' '.join(cmd)}\n{r.stderr[-2000:]}")
    return r.stdout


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
        h = hashlib.sha256()
        with p.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        components.append({"type": "machine-learning-model", "name": p.name, "bom-ref": rel.as_posix(),
                           "hashes": [{"alg": "SHA-256", "content": h.hexdigest()}],
                           "properties": [{"name": "unibom:file", "value": rel.as_posix()},
                                          {"name": "unibom:format", "value": fmt},
                                          {"name": "unibom:size", "value": str(p.stat().st_size)}]})
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"properties": [{"name": "unibom:generator",
                                         "value": "scripts/real_images.py: minimal AI-BOM built from model files; not a vendor BOM"}]},
            "components": components}


def prepare(name: str) -> None:
    ref = IMAGES[name]
    work = WORK / name
    bundle = work / "bundle"
    if bundle.exists():
        sys.exit(f"refusing: {bundle} already exists (delete it by hand to prepare again)")
    work.mkdir(parents=True, exist_ok=True)
    tar = work / "export.tar"
    sh("docker", "pull", "--platform", "linux/amd64", ref)
    container = sh("docker", "create", "--platform", "linux/amd64", ref, "never-started").strip()
    try:
        sh("docker", "export", "-o", str(tar), container)
    finally:
        sh("docker", "rm", container)
    rootfs = bundle / "rootfs"
    info = {"image": ref, "unpack": extract(tar, rootfs)}
    tar.unlink()
    bom = bundle / "bom"
    bom.mkdir()
    (bom / "sbom.cdx.json").write_text(sh("syft", f"dir:{rootfs}", "-o", "cyclonedx-json@1.6", "-q"))
    sh("docker", "pull", THEIA)
    (bom / "cbom.cdx.json").write_text(sh("docker", "run", "--rm", "--network", "none", "--mount",
                                          f"type=bind,source={rootfs.resolve()},target=/scan,readonly",
                                          THEIA, "dir", "/scan", "--spec-version", "1.6"))
    aibom = make_aibom(rootfs)
    (bom / "aibom.cdx.json").write_text(json.dumps(aibom, indent=1))
    info["syft"] = sh("syft", "version").split("Version:")[1].split()[0]
    info["theia_image_id"] = sh("docker", "image", "inspect", THEIA, "--format", "{{.Id}}").strip()
    info["components"] = {n: len(json.loads((bom / f"{n}.cdx.json").read_text()).get("components", []) or [])
                          for n in ("sbom", "cbom", "aibom")}
    (work / "provenance.json").write_text(json.dumps(info, indent=1))
    print(json.dumps(info, indent=1))


def audit_sample(findings: list[dict]) -> list[dict]:
    """A seeded random sample of the auditable findings (all of them if there are at most SAMPLE)."""
    pool = sorted((f for f in findings if f["status"] != "UNVERIFIABLE" and f["class"] not in NOT_AUDITED),
                  key=lambda f: (f["image"], f["class"], f["subject"]))
    chosen = pool if len(pool) <= SAMPLE else random.Random(SEED).sample(pool, SAMPLE)
    chosen = sorted(chosen, key=lambda f: (f["image"], f["class"], f["subject"]))
    return [{"id": i, **f, "verdict": "", "cause": ""} for i, f in enumerate(chosen, 1)]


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


def run() -> None:
    commit = check_frozen()
    if (OUT / "real_images.json").exists():
        sys.exit("refusing: the real images were already evaluated (run-once rule)")
    missing = [n for n in IMAGES if not (WORK / n / "provenance.json").is_file()]
    if missing:
        sys.exit(f"prepare these first: {', '.join(missing)}")
    from unibom.verify import verify

    res, findings = {"rules_frozen_commit": commit, "images": {}}, []
    for name in IMAGES:
        rep = verify(WORK / name / "bundle", None, REF_DATE)
        res["images"][name] = {"provenance": json.loads((WORK / name / "provenance.json").read_text()),
                               "verify_s": round(rep.runtime_s, 2), "summary": rep.summary(),
                               "by_class": dict(sorted(Counter(f"{f.cls} {f.status}" for f in rep.findings).items()))}
        findings += [{"image": name, "class": f.cls, "status": f.status, "subject": f.subject, "message": f.message}
                     for f in rep.findings]
    sample = audit_sample(findings)
    res["findings_total"], res["audit_sample_size"] = len(findings), len(sample)
    res["findings"] = findings
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "real_images.json").write_text(json.dumps(res, indent=1))
    with (OUT / "real_images_audit.csv").open("w", newline="") as fh:
        w = csv.DictWriter(fh, FIELDS)
        w.writeheader()
        w.writerows(sample)
    print(json.dumps({n: v["summary"] for n, v in res["images"].items()}, indent=1))
    print(f"audit: fill the verdict (TP or FP) and cause columns of {OUT / 'real_images_audit.csv'}")


def summarise(rows: list[dict]) -> str:
    bad = [r["id"] for r in rows if r["verdict"].strip().upper() not in {"TP", "FP"}]
    if bad:
        raise ValueError(f"rows without a TP / FP verdict: {', '.join(map(str, bad))}")
    n = len(rows)
    fp = [r for r in rows if r["verdict"].strip().upper() == "FP"]
    lo, hi = wilson(len(fp), n) if n else (0.0, 0.0)
    lines = ["# Real container images: manual audit of findings", "",
             "Audited by one author. BOMs were generated by tools from the same images, so this measures false positives only;",
             "it says nothing about recall or about vendor BOMs. C08 and C15 findings and UNVERIFIABLE findings are not audited.", "",
             f"Audited findings: {n}. False positives: {len(fp)}" +
             (f" ({100 * len(fp) / n:.0f}%, 95% Wilson interval {100 * lo:.0f}-{100 * hi:.0f}%)." if n else "."), "",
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


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("prepare").add_argument("name", choices=sorted(IMAGES))
    sub.add_parser("run")
    sub.add_parser("report")
    a = ap.parse_args()
    {"prepare": lambda: prepare(a.name), "run": run, "report": report}[a.cmd]()


if __name__ == "__main__":
    main()

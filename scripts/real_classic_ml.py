"""Real classic machine-learning models: an addition to the real-artifact case study.

Declared and pinned on 2026-12-10, after the rules-frozen-v5 tag and before any real artifact had been evaluated.
The rules and scripts/real_images.py are unchanged.

Selection, from Hugging Face file listings only: repositories tagged `sklearn`, in order of downloads, with an
MIT / Apache / BSD licence and a model file under 50 MB; the first with a `.pkl` file (its first `.pkl`) and the
first with a `.joblib` file.

    python -m scripts.real_classic_ml prepare     # network: downloads the files, builds the AI-BOMs
    python -m scripts.real_classic_ml run         # ONCE

The files are pickles from strangers: they are never loaded, only read with pickletools by the frozen extractor.
No container image is involved, so each bundle holds just the model file and an AI-BOM (same tool chain as
scripts/real_images.py); there is no SBOM or CBOM.
"""
from __future__ import annotations

import argparse
import json
import sys

import scripts.real_images as ri

HF = "https://huggingface.co"
TARGETS = {
    "sklearn-pkl": ri._file(
        "opt/models/churn_model.pkl",
        f"{HF}/OKTAYBBS/DataScientst-models/resolve/c40104b6f379f3bc7a0f5d000cdf35fa8caf9467/classification/churn_model.pkl",
        "746ebfaca9bfb1bdee915c5a016a0f12a20a550438d41d3e889e8f3796d9b6b6"),
    "sklearn-joblib": ri._file(
        "opt/models/sklearn_model.joblib",
        f"{HF}/2gether330/diabetes-rf-regressor/resolve/dfd32a45edd8a3f48f12c8e7fff250f84d5bfd40/sklearn_model.joblib",
        "02703c3c1b7d58b3aa273c0b361f09ea0ce60a44d7be4a3b171a353d9ad986e2"),
}
WORK = ri.ROOT / "data/real/classic_ml"                # gitignored
OUT = ri.OUT


def prepare() -> None:
    for name, f in TARGETS.items():
        work = WORK / name
        if (work / "provenance.json").exists():
            print(f"{name} already prepared")
            continue
        rootfs = work / "bundle/rootfs"
        added = ri.add_files([f], work / "download", rootfs)
        aibom, source = ri.third_party_aibom(rootfs, f["path"])
        (work / "bundle/bom").mkdir(parents=True)
        (work / "bundle/bom/aibom.cdx.json").write_text(json.dumps(aibom, indent=1))
        (work / "provenance.json").write_text(json.dumps({"files": added, "aibom": source}, indent=1))
        print(name, source["tool"])


def run() -> None:
    commit = ri.check_frozen()
    if (OUT / "real_classic_ml.json").exists():
        sys.exit("refusing: already evaluated (run-once rule)")
    if not all((WORK / n / "provenance.json").is_file() for n in TARGETS):
        sys.exit("prepare first")
    from unibom.extract import scan
    from unibom.verify import verify

    res = {"rules_frozen_commit": commit, "models": {}}
    for name, f in TARGETS.items():
        bundle = WORK / name / "bundle"
        models = {m.path: m for m in scan(bundle / "rootfs").models}
        m = models.get(f["path"])
        rep = verify(bundle, None, ri.REF_DATE)
        res["models"][name] = {
            "provenance": json.loads((WORK / name / "provenance.json").read_text()),
            "recognised_as": m.fmt if m else None,
            "readable": bool(m and m.readable),
            "dangerous_imports": m.unsafe if m else [],
            "imports_outside_allowlist": m.unknown_imports if m else [],
            "findings": [{"class": x.cls, "status": x.status, "subject": x.subject, "message": x.message}
                         for x in rep.findings],
        }
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "real_classic_ml.json").write_text(json.dumps(res, indent=1))
    print(json.dumps(res, indent=1))


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("cmd", choices=["prepare", "run"])
    {"prepare": prepare, "run": run}[ap.parse_args().cmd]()


if __name__ == "__main__":
    main()

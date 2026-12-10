"""One image the rules have never seen: wyoming-piper with a Piper voice (docs/SPEC.md, second round).

BOMs are generated exactly as for the other images (scripts/real_images.py). The image is run once, with
unibom/ unchanged since the tag rules-frozen-v7. Nothing from the image or the voice is executed.

    python3 -m scripts.unseen_image prepare     # download, export, generate the BOMs
    python3 -m scripts.unseen_image run         # once
"""
from __future__ import annotations

import csv
import json
import subprocess
import sys
from collections import Counter

from scripts import real_images as ri

NAME = "piper"
TAG = "rules-frozen-v7"
OUT = ri.ROOT / "results/v7-posthoc"
VOICE = (f"{ri.HF}/rhasspy/piper-voices/resolve/b955d4c0b44d917ff51af8cd5710545f874ccc54/"
         "en/en_US/lessac/medium/en_US-lessac-medium.onnx")
ri.TARGETS[NAME] = {
    "image": "rhasspy/wyoming-piper@sha256:b718e55fcec9b1e0754f1581a855a2ef6711b8c34b174942da469fc23ce498e1",
    "model": "opt/models/en_US-lessac-medium.onnx",
    "files": [ri._file("opt/models/en_US-lessac-medium.onnx", VOICE,
                       "5efe09e69902187827af646e1a6e9d269dee769f9877d17b16b1b46eeaaf019f"),
              ri._file("opt/models/en_US-lessac-medium.onnx.json", VOICE + ".json")],
}


def check_frozen() -> str:
    git = lambda *a: subprocess.run(["git", *a], capture_output=True, text=True, cwd=ri.ROOT)
    tag = git("rev-parse", "-q", "--verify", f"refs/tags/{TAG}")
    if tag.returncode or git("diff", "--quiet", TAG, "--", "unibom", "scripts/real_images.py").returncode:
        sys.exit(f"refusing: tag {TAG} is missing, or the rules changed since it")
    return git("rev-parse", f"{TAG}^{{commit}}").stdout.strip()


def run() -> None:
    commit = check_frozen()
    result = OUT / "unseen_piper.json"
    if result.exists():
        sys.exit("refusing: the unseen image was already evaluated (run-once rule)")
    from unibom.extract import scan
    from unibom.verify import verify

    work = ri.WORK / NAME
    rep = verify(work / "bundle", None, ri.REF_DATE)
    findings = [{"image": NAME, "class": f.cls, "status": f.status, "subject": f.subject, "message": f.message}
                for f in rep.findings]
    sample = ri.audit_sample(findings)
    OUT.mkdir(parents=True, exist_ok=True)
    result.write_text(json.dumps({
        "rules_frozen_commit": commit, "provenance": json.loads((work / "provenance.json").read_text()),
        "verify_s": round(rep.runtime_s, 2), "summary": rep.summary(), "notes": rep.notes,
        "by_class": dict(sorted(Counter(f"{f.cls} {f.status}" for f in rep.findings).items())),
        "added_files": ri.recognised(work, scan(work / "bundle/rootfs")), "findings": findings}, indent=1))
    with (OUT / "unseen_piper_audit.csv").open("w", newline="") as fh:
        w = csv.DictWriter(fh, ri.FIELDS, lineterminator="\n")
        w.writeheader()
        w.writerows(sample)
    mutations = ri.mutations(NAME)
    (OUT / "unseen_piper_mutations.json").write_text(json.dumps(mutations, indent=1))
    d = json.loads(result.read_text())
    print(json.dumps({k: d[k] for k in ("summary", "by_class", "notes", "added_files", "verify_s")}, indent=1))
    print(json.dumps(mutations, indent=1))
    print(f"sample to audit: {len(sample)} rows")


if __name__ == "__main__":
    if sys.argv[1:] == ["prepare"]:
        ri.prepare(NAME)
    elif sys.argv[1:] == ["run"]:
        run()
    else:
        sys.exit(__doc__)

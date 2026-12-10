"""Run the four real images again after the post-hoc fixes (docs/SPEC.md), next to the original v5 run.

Not a held-out evaluation: the fixes were derived from these images. The original files in results/v5/ are only read.

    python3 -m scripts.posthoc_real
"""
from __future__ import annotations

import csv
import json
from collections import Counter

from scripts.real_images import FIELDS, REF_DATE, ROOT, TARGETS, WORK, audit_sample, drift, mutations
from unibom.verify import verify

BEFORE = ROOT / "results/v5"
OUT = ROOT / "results/v6-posthoc"


def compare(before: list[dict], after: list[dict]) -> str:
    """Findings per image and class before and after, without UNVERIFIABLE ones."""
    count = lambda rows: Counter((r["image"], r["class"]) for r in rows if r["status"] != "UNVERIFIABLE")
    a, b = count(before), count(after)
    lines = ["# Real images before and after the post-hoc fixes", "",
             "CONFIRMED and REVIEW findings. The fixes were derived from these images, so this shows that they act as",
             "intended here, not how they generalise.", "", "| Image | Class | Before (v5) | After |", "|---|---|---|---|"]
    lines += [f"| {i} | {c} | {a[i, c]} | {b[i, c]} |" for i, c in sorted(a.keys() | b.keys())]
    return "\n".join(lines) + "\n"


def main() -> None:
    findings, images = [], {}
    for name in TARGETS:
        if not (WORK / name / "provenance.json").is_file():
            continue
        rep = verify(WORK / name / "bundle", None, REF_DATE)
        images[name] = {"verify_s": round(rep.runtime_s, 2), "summary": rep.summary(), "notes": rep.notes}
        findings += [{"image": name, "class": f.cls, "status": f.status, "subject": f.subject, "message": f.message}
                     for f in rep.findings]
    sample = audit_sample(findings)
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "real_images.json").write_text(json.dumps({"images": images, "findings": findings}, indent=1))
    sheet = OUT / "real_images_audit_rubric.csv"
    if sheet.exists():
        print(f"keeping the existing audit sheet {sheet}")
    else:
        with sheet.open("w", newline="") as fh:
            w = csv.DictWriter(fh, FIELDS, lineterminator="\n")
            w.writeheader()
            w.writerows(sample)
    extra = {"drift": drift(), "mutations": [m for name in images for m in mutations(name)]}
    (OUT / "real_drift_mutations.json").write_text(json.dumps(extra, indent=1))
    before = json.loads((BEFORE / "real_images.json").read_text())["findings"]
    text = compare(before, findings)
    (OUT / "before_after.md").write_text(text)
    print(text)
    print(json.dumps(images, indent=1))
    print(json.dumps(extra, indent=1))
    print(f"sample to audit: {len(sample)} rows")


if __name__ == "__main__":
    main()

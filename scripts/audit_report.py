"""Report a marked audit sheet per stratum and per class (rubric: results/v5/audit_rubric.md).

    python3 -m scripts.audit_report SHEET.csv OUT.md ["note shown under the title"]
    python3 -m scripts.audit_report paths      # where all vLLM C01 findings come from, against the sample

No overall rate is printed: the strata differ too much in size for one number to mean anything.
"""
from __future__ import annotations

import csv
import json
import re
import sys
from collections import Counter
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "results/v5"
LOW = "LOW-VALUE:"
PATH_TYPES = ("tests", "docs or examples", "other site-packages file", "not a file path")


def path_type(subject: str) -> str:
    """Kind of place a finding points to, judged from the path alone (a docstring in library code is not 'docs')."""
    path = re.sub(r"#L\d+$", "", subject)
    if "site-packages/" not in path:
        return "not a file path"
    parts = path.split("site-packages/", 1)[1].lower().split("/")
    dirs, name = set(parts[:-1]), parts[-1]
    if dirs & {"test", "tests", "testing"} or re.match(r"(test_.*|.*_test|conftest)\.py$", name):
        return "tests"
    if dirs & {"doc", "docs", "example", "examples"} or name.endswith((".md", ".rst")):
        return "docs or examples"
    return "other site-packages file"


def counts(rows: list[dict]) -> tuple[int, int, int]:
    """(TP, of which low-value, FP)."""
    tp = [r for r in rows if r["verdict"].strip().upper() == "TP"]
    return len(tp), sum(r["cause"].strip().startswith(LOW) for r in tp), len(rows) - len(tp)


def report(rows: list[dict], note: str = "") -> str:
    bad = [r["id"] for r in rows if r["verdict"].strip().upper() not in {"TP", "FP"}]
    if bad:
        raise ValueError(f"rows without a TP / FP verdict: {', '.join(bad)}")
    bad = [r["id"] for r in rows if r["verdict"].strip().upper() == "FP" and
           (not r["cause"].strip() or r["cause"].strip().startswith(LOW))]
    if bad:
        raise ValueError(f"FP rows need a cause, and LOW-VALUE is for TP rows only: {', '.join(bad)}")
    strata: dict[tuple, list] = {}
    for r in rows:
        strata.setdefault((r["image"], r["class"]), []).append(r)
    lines = ["# Real container images: manual audit of sampled findings", ""]
    if note:
        lines += [f"**{note}**", ""]
    lines += ["One author, not blinded; the rubric (`audit_rubric.md`) was written by the tool's developer. A stratified",
              "sample, so it says nothing about recall. C08, C15 and UNVERIFIABLE findings were not sampled.", "",
              "## Per stratum", "",
              "| Image | Class | Findings in stratum | Audited | TP | TP that are low-value | FP |", "|---|---|---|---|---|---|---|"]
    for (image, cls), s in sorted(strata.items()):
        tp, low, fp = counts(s)
        lines.append(f"| {image} | {cls} | {s[0]['stratum_size']} | {len(s)} | {tp}/{len(s)} | {low}/{len(s)} | {fp}/{len(s)} |")
    lines += ["", "## Per class", "",
              "| Class | Findings in audited strata | Audited | TP | TP that are low-value | FP |", "|---|---|---|---|---|---|"]
    for cls in sorted({r["class"] for r in rows}):
        s = [r for r in rows if r["class"] == cls]
        size = sum(int(v[0]["stratum_size"]) for k, v in strata.items() if k[1] == cls)
        tp, low, fp = counts(s)
        lines.append(f"| {cls} | {size} | {len(s)} | {tp}/{len(s)} | {low}/{len(s)} | {fp}/{len(s)} |")
    lines += ["", "## Causes", ""]
    for r in rows:
        if r["cause"].strip():
            lines.append(f"- {r['verdict'].strip().upper()} {r['image']} {r['class']} `{r['subject']}`: {r['cause'].strip()}")
    return "\n".join(lines) + "\n"


def paths(findings: list[dict], sample: list[dict]) -> str:
    """All auditable vLLM C01 findings by path type, next to the sampled ones."""
    pick = lambda rows: [r["subject"] for r in rows if r["image"] == "vllm" and r["class"] == "C01"
                         and r["status"] != "UNVERIFIABLE"]
    every, some = pick(findings), pick(sample)
    a, b = Counter(map(path_type, every)), Counter(map(path_type, some))
    lines = ["# vLLM C01 findings by path type", "",
             "Descriptive count of every vLLM C01 finding that could be sampled, next to the audited sample.",
             "The type is judged from the path alone.", "",
             f"| Path type | All ({len(every)}) | Audited sample ({len(some)}) |", "|---|---|---|"]
    lines += [f"| {t} | {a[t]} ({100 * a[t] / len(every):.1f}%) | {b[t]} ({100 * b[t] / len(some):.1f}%) |"
              for t in PATH_TYPES]
    mention = lambda s: bool(re.search(r"#L\d+$", s))
    lines += ["", f"Entries that point to a line of source code (`file#Lnn`): {sum(map(mention, every))} of {len(every)} "
                  f"in all, {sum(map(mention, some))} of {len(some)} in the sample."]
    return "\n".join(lines) + "\n"


def read(path: Path) -> list[dict]:
    with path.open(newline="") as fh:
        return list(csv.DictReader(fh))


def main(argv: list[str]) -> None:
    if argv == ["paths"]:
        findings = json.loads((OUT / "real_images.json").read_text())["findings"]
        text = paths(findings, read(OUT / "real_images_audit_rubric.csv"))
        (OUT / "real_images_c01_paths.md").write_text(text)
    elif len(argv) in (2, 3):
        try:
            text = report(read(Path(argv[0])), *argv[2:])
        except ValueError as e:
            sys.exit(str(e))
        Path(argv[1]).write_text(text)
    else:
        sys.exit(__doc__)
    print(text)


if __name__ == "__main__":
    main(sys.argv[1:])

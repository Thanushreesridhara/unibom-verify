"""Recall on the classes where at least one baseline can emit findings (C01-C03, C05-C07, C13).

Reads <results_dir>/*_test.json (written by bench.evaluate); writes comparable_classes.{json,md} next to them.
    python scripts/comparable_classes.py [results_dir]
All benchmark data is synthetic.
"""
import json
import sys
from pathlib import Path

COMPARABLE = ["C01", "C02", "C03", "C05", "C06", "C07", "C13"]
TOOLS = ["unibom", "b1_normalized", "b1_raw", "b3", "b4", "b5"]


def comparable_counts(result: dict, classes=COMPARABLE) -> dict:
    pc = result["per_class"]
    tp = sum(pc.get(c, {}).get("tp", 0) for c in classes)
    fn = sum(pc.get(c, {}).get("fn", 0) for c in classes)
    fp = sum(pc.get(c, {}).get("fp", 0) for c in classes)
    return {"tp": tp, "fn": fn, "fp": fp, "n": tp + fn}


def main(d: Path) -> None:
    res = {t: comparable_counts(json.load(open(d / f"{t}_test.json"))) for t in TOOLS}
    (d / "comparable_classes.json").write_text(json.dumps({"classes": COMPARABLE, "tools": res}, indent=1))
    full = json.load(open(d / "unibom_test.json"))
    u = full["per_class"]
    count = lambda c: u.get(c, {}).get("tp", 0) + u.get(c, {}).get("fn", 0)
    per = {c: count(c) for c in COMPARABLE}
    n = res["unibom"]["n"]
    found = full["lists"]["tp"] + full["lists"]["fn"]                   # [bundle, class, subject, ...]
    opaque = sum(1 for x in found if x[1] == "C02" and x[2].startswith("generic:"))
    content = sum(1 for x in found if x[1] == "C13" and x[2].endswith((":chat_template", ":external_data")))
    lines = [f"# Recall on comparable classes ({', '.join(COMPARABLE)}; n = {n} ground-truth findings, synthetic test split)", "",
             "| Tool | TP | FN | FP | Recall |", "|---|---|---|---|---|"]
    for t, r in res.items():
        lines.append(f"| {t} | {r['tp']} | {r['fn']} | {r['fp']} | {r['tp'] / r['n']:.3f} |")
    lines += ["", "## Definition",
              "Comparable classes = classes that at least one baseline can emit by design, taken from the `COVERED` table in "
              "`bench/baselines.py`: B1 Syft+diff C01-C03, B3 picklescan C13, B4 crypto stand-in C05-C07 (B5 is their union). "
              "Ground-truth findings per class: " + ", ".join(f"{c} {k}" for c, k in per.items()) + f" (total {sum(per.values())}).", "",
              "Cases to keep in mind (reported, not resolved in UniBOM's favour):",
              f"- C04: Grype (B2) can emit it, but its real vulnerability data is not comparable with the synthetic `SYN-` advisories, and B5 excludes Grype, so C04 ({count('C04')} findings) is not in the set.",
              f"- C02: included although {opaque} of its {count('C02')} findings are generic components that a package diff cannot emit; this lowers the baselines' recall.",
              "- C03 and C01: included although some of their findings concern model files and AI-BOM entries that B1 does not read.",
              f"- C13: included although {content} of its {count('C13')} findings are chat templates or ONNX external-data paths, which a pickle scanner is not built to find; this also lowers the baselines' recall.",
              "- All other classes: no baseline emits them, so they are outside the set; the all-class numbers include them."]
    (d / "comparable_classes.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main(Path(sys.argv[1] if len(sys.argv) > 1 else "results/v2/test"))

"""Recall on the classes where at least one baseline can emit findings (C01-C03, C05-C07, C13).

Reads results/v2/test/*_test.json (written by bench.evaluate); writes comparable_classes.{json,md} next to them.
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
    u = json.load(open(d / "unibom_test.json"))["per_class"]
    per = {c: u[c]["tp"] + u[c]["fn"] for c in COMPARABLE}
    n = res["unibom"]["n"]
    lines = [f"# Recall on comparable classes ({', '.join(COMPARABLE)}; n = {n} ground-truth findings, synthetic test split)", "",
             "| Tool | TP | FN | FP | Recall |", "|---|---|---|---|---|"]
    for t, r in res.items():
        lines.append(f"| {t} | {r['tp']} | {r['fn']} | {r['fp']} | {r['tp'] / r['n']:.3f} |")
    lines += ["", "## Definition and the 51-finding set",
              "Comparable classes = classes that at least one baseline can emit by design, taken from the `COVERED` table in `bench/baselines.py` "
              "(unchanged since its first commit 171d460, which is an ancestor of tag `rules-frozen-v2` and was made after the first freeze, before any test-split evaluation of the baselines): B1 Syft+diff C01-C03, B3 picklescan C13, B4 crypto stand-in C05-C07 "
              "(B5 is their union). The rule is applied to every class mechanically; ground-truth findings per class: "
              + ", ".join(f"{c} {k}" for c, k in per.items()) + f" (total {sum(per.values())}).", "",
              "Ambiguous cases (reported, not resolved in UniBOM's favour):",
              "- C04: Grype (B2) can emit it, but its real vulnerability data is not comparable with the synthetic `SYN-` advisories, and B5 excludes Grype, so C04 (5 findings) is not in the set.",
              "- C02: included although 20 of its 21 findings are opaque generic components (ground truth UNVERIFIABLE) that a package diff cannot emit; this lowers the baselines' comparable-class recall (see `results/baseline_error_analysis.md`).",
              "- C03 and C01: included although some of their findings concern model files and AI-BOM entries that B1 does not read.",
              "- C13: included for picklescan only for files with the extensions it is run on (`.pt .pth .pkl .ckpt .bin`).",
              "- C08-C12, C14, C16-C18: no baseline emits them, so they are outside the set; the all-class numbers in Table 2 include them."]
    (d / "comparable_classes.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main(Path(sys.argv[1] if len(sys.argv) > 1 else "results/v2/test"))

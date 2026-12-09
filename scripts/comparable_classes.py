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
    n = res["unibom"]["n"]
    lines = [f"# Recall on comparable classes ({', '.join(COMPARABLE)}; n = {n} ground-truth findings, synthetic test split)", "",
             "| Tool | TP | FN | FP | Recall |", "|---|---|---|---|---|"]
    for t, r in res.items():
        lines.append(f"| {t} | {r['tp']} | {r['fn']} | {r['fp']} | {r['tp'] / r['n']:.3f} |")
    (d / "comparable_classes.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main(Path(sys.argv[1] if len(sys.argv) > 1 else "results/v2/test"))

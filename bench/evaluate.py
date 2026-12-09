"""Evaluate UniBOM-Verify, its ablations and the baselines on a benchmark split.

    python -m bench.evaluate --split dev
    python -m bench.evaluate --split test            # run once, after the git tag `rules-frozen`

A finding is a true positive if its (class, subject) pair is in truth.json. Status accuracy is reported
separately (share of true positives whose status equals the ground-truth status). All benchmark data is synthetic.
"""
from __future__ import annotations

import argparse
import json
import statistics
import subprocess
import sys
import time
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from bench import baselines as B  # noqa: E402
from bench.generate import REF_DATE  # noqa: E402
from unibom.model import CLASSES  # noqa: E402
from unibom.verify import load_advisories, verify  # noqa: E402

INFORMATIONAL = {"C15"}   # v2: quantum-vulnerable public-key crypto; REVIEW-level, reported separately from the fault classes
ALL_CLASSES = sorted(c for c in CLASSES if c not in INFORMATIONAL)
TOOLS = ["unibom", "unibom_no_normalize", "unibom_no_cross", "b0", "b1_normalized", "b1_raw", "b2", "b3", "b4", "b5"]


def run_tool(tool: str, bundle: Path, adv):
    """Return a set of (class, subject, status), or None if the tool is unavailable."""
    if tool == "unibom":
        return {(f.cls, f.subject, f.status) for f in verify(bundle, adv, REF_DATE).findings}
    if tool == "unibom_no_normalize":
        return {(f.cls, f.subject, f.status) for f in verify(bundle, adv, REF_DATE, normalize=False).findings}
    if tool == "unibom_no_cross":
        return {(f.cls, f.subject, f.status) for f in verify(bundle, adv, REF_DATE, cross=False).findings}
    if tool == "b0":
        return B.b0_schema(bundle)[0]
    if tool == "b1_normalized":
        return B.b1_syft_diff(bundle, True)
    if tool == "b1_raw":
        return B.b1_syft_diff(bundle, False)
    if tool == "b2":
        return B.b2_grype(bundle)
    if tool == "b3":
        return B.b3_picklescan(bundle)
    if tool == "b4":
        return B.b4_crypto_standin(bundle, REF_DATE)
    if tool == "b5":
        return B.b5_union(bundle, REF_DATE)
    raise ValueError(tool)


def prf(tp, fp, fn):
    p = tp / (tp + fp) if tp + fp else None
    r = tp / (tp + fn) if tp + fn else None
    f = 2 * p * r / (p + r) if p and r else (0.0 if p is not None and r is not None else None)
    return {"tp": tp, "fp": fp, "fn": fn, "precision": p, "recall": r, "f1": f}


def evaluate(tool: str, split: str, data: Path):
    bundles = sorted(data.glob(f"{split}-*"))
    adv = load_advisories("bench/advisories.json")
    per = defaultdict(lambda: [0, 0, 0])
    lists = {"tp": [], "fp": [], "fn": []}
    status_ok = status_n = 0
    runtimes = []
    neg_pairs = fp_pairs = 0
    info = [0, 0, 0]   # informational C15: tp, fp, fn
    for b in bundles:
        truth = json.loads((b / "truth.json").read_text())["truth"]
        T = {(x["class"], x["subject"]): x["status"] for x in truth}
        t0 = time.perf_counter()
        out = run_tool(tool, b, adv)
        runtimes.append(time.perf_counter() - t0)
        if out is None:
            return {"tool": tool, "split": split, "skipped": "tool binary not installed"}
        P = {(c, s): st for c, s, st in out}
        for k in [k for k in set(T) | set(P) if k[0] in INFORMATIONAL]:
            info[0 if k in T and k in P else 1 if k in P else 2] += 1
        T = {k: v for k, v in T.items() if k[0] not in INFORMATIONAL}
        P = {k: v for k, v in P.items() if k[0] not in INFORMATIONAL}
        for k in set(T) | set(P):
            if k in T and k in P:
                per[k[0]][0] += 1
                lists["tp"].append([b.name, *k])
                status_n += 1
                status_ok += P[k] == T[k]
            elif k in P:
                per[k[0]][1] += 1
                lists["fp"].append([b.name, *k, P[k]])
            else:
                per[k[0]][2] += 1
                lists["fn"].append([b.name, *k, T[k]])
        tc = {c for c, _ in T}
        pc = {c for c, _ in P}
        neg_pairs += len(ALL_CLASSES) - len(tc)
        fp_pairs += len(pc - tc)
    tp = sum(v[0] for v in per.values()); fp = sum(v[1] for v in per.values()); fn = sum(v[2] for v in per.values())
    emitted = sorted({k[0] for k in lists["tp"] and [(x[1],) for x in lists["tp"]]} | {x[1] for x in lists["fp"]})
    rt = sorted(runtimes)
    return {
        "tool": tool, "split": split, "n_bundles": len(bundles),
        "micro": prf(tp, fp, fn),
        "per_class": {c: prf(*per[c]) for c in ALL_CLASSES if c in per},
        "status_accuracy": status_ok / status_n if status_n else None,
        "fnr": fn / (tp + fn) if tp + fn else None,
        "fpr_bundle_class": fp_pairs / neg_pairs if neg_pairs else None,
        "classes_with_any_output": emitted,
        "runtime_s": {"median": statistics.median(rt), "p95": rt[min(len(rt) - 1, int(0.95 * len(rt)))]},
        "informational_c15": prf(*info),
        "lists": lists,
    }


def git(*a):
    return subprocess.run(["git", *a], capture_output=True, text=True)


def fmt(x):
    return "-" if x is None else f"{x:.3f}"


def write_summary(res: dict, split: str, out: Path):
    lines = [f"# Results summary ({split} split, synthetic benchmark)", "",
             "All numbers are produced by `python -m bench.evaluate`. Benchmark devices, versions and advisories are synthetic.",
             "A finding is a TP if its (class, subject) pair is in the ground truth.", "",
             "## Overall", "",
             "| Tool | TP | FP | FN | Precision | Recall | F1 | FNR | FPR (bundle-class) | Status acc. | Median ms | p95 ms |",
             "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for t, r in res.items():
        if "skipped" in r:
            lines.append(f"| {t} | skipped: {r['skipped']} | | | | | | | | | | |")
            continue
        m = r["micro"]
        lines.append(f"| {t} | {m['tp']} | {m['fp']} | {m['fn']} | {fmt(m['precision'])} | {fmt(m['recall'])} | {fmt(m['f1'])} | "
                     f"{fmt(r['fnr'])} | {fmt(r['fpr_bundle_class'])} | {fmt(r['status_accuracy'])} | "
                     f"{r['runtime_s']['median'] * 1000:.1f} | {r['runtime_s']['p95'] * 1000:.1f} |")
    lines += ["", "## Informational C15 (quantum-vulnerable public-key assets, REVIEW; excluded from the numbers above)", "",
              "| Tool | TP | FP | FN | Precision | Recall |", "|---|---|---|---|---|---|"]
    for t, r in res.items():
        if "skipped" not in r and t.startswith("unibom"):
            i = r["informational_c15"]
            lines.append(f"| {t} | {i['tp']} | {i['fp']} | {i['fn']} | {fmt(i['precision'])} | {fmt(i['recall'])} |")
    lines += ["", "## Per-class recall (precision in brackets)", "", "| Class | " + " | ".join(res) + " |",
              "|---|" + "---|" * len(res)]
    for c in ALL_CLASSES:
        cells = []
        for t, r in res.items():
            pc = None if "skipped" in r else r["per_class"].get(c)
            cells.append("-" if pc is None else f"{fmt(pc['recall'])} ({fmt(pc['precision'])})")
        lines.append(f"| {c} {CLASSES[c].split(':')[0]} | " + " | ".join(cells) + " |")
    lines += ["", "`-` = tool produced no finding and the class has no ground truth in this split, or the tool cannot emit the class.",
              "B2 (Grype) uses real vulnerability data and is not comparable with the synthetic SYN- advisories; B4 is a stand-in script.",
              "B0 checks structure only and never emits taxonomy findings."]
    out.write_text("\n".join(lines) + "\n")


def figure(res: dict, split: str, out: Path):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    u, b5 = res.get("unibom"), res.get("b5")
    if not u or "skipped" in u or not b5 or "skipped" in b5:
        return
    cls = [c for c in ALL_CLASSES if c in u["per_class"] and (u["per_class"][c]["tp"] + u["per_class"][c]["fn"]) > 0]
    rec = lambda r, c: (r["per_class"].get(c, {}).get("recall") or 0.0)
    x = range(len(cls))
    fig, ax = plt.subplots(figsize=(3.3, 2.1))
    ax.bar([i - 0.2 for i in x], [rec(u, c) for c in cls], 0.4, label="UniBOM-Verify", color="#1f77b4")
    ax.bar([i + 0.2 for i in x], [rec(b5, c) for c in cls], 0.4, label="Union baseline (B5)", color="#ff7f0e")
    ax.set_xticks(list(x)); ax.set_xticklabels(cls, rotation=90, fontsize=6)
    ax.set_ylabel("Recall", fontsize=7); ax.set_ylim(0, 1.0); ax.set_yticks([0, 0.25, 0.5, 0.75, 1.0]); ax.tick_params(axis="y", labelsize=6)
    ax.legend(fontsize=5.5, loc="upper center", ncol=2, frameon=False, bbox_to_anchor=(0.5, -0.32))
    fig.tight_layout()
    fig.savefig(out, format="pdf")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--split", required=True, choices=["dev", "test"])
    ap.add_argument("--tools", nargs="*", default=TOOLS)
    ap.add_argument("--data", default="bench/data")
    ap.add_argument("--out", default="results")
    ap.add_argument("--tag", default="rules-frozen", help="freeze tag to check (v2: rules-frozen-v2)")
    ap.add_argument("--force", action="store_true", help="re-run the test split (breaks the run-once rule; do not use)")
    a = ap.parse_args()
    out = Path(a.out); out.mkdir(parents=True, exist_ok=True)
    meta = {"commit": git("rev-parse", "HEAD").stdout.strip()}
    if a.split == "test":
        if git("rev-parse", "-q", "--verify", f"refs/tags/{a.tag}").returncode != 0:
            sys.exit(f"refusing: git tag {a.tag} does not exist")
        if git("merge-base", "--is-ancestor", a.tag, "HEAD").returncode != 0:
            sys.exit(f"refusing: {a.tag} is not an ancestor of HEAD")
        if git("diff", "--quiet", a.tag, "--", "unibom", "bench/generate.py").returncode != 0 and not a.force:
            sys.exit(f"refusing: unibom/ or bench/generate.py changed since {a.tag}")
        if "unibom" in a.tools and (out / f"unibom_{a.split}.json").exists() and not a.force:
            sys.exit("refusing: the test split was already evaluated (run-once rule)")
        meta["rules_frozen_commit"] = git("rev-parse", a.tag).stdout.strip()
    res = {}
    for t in a.tools:
        r = evaluate(t, a.split, Path(a.data))
        r["meta"] = meta
        res[t] = r
        (out / f"{t}_{a.split}.json").write_text(json.dumps(r, indent=1))
        print(t, "skipped" if "skipped" in r else {k: (round(v, 3) if isinstance(v, float) else v) for k, v in r["micro"].items()})
    write_summary(res, a.split, out / f"summary_{a.split}.md")
    figure(res, a.split, out / f"fig_recall_{a.split}.pdf")


if __name__ == "__main__":
    main()

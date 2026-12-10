"""Two extra real baselines on the synthetic test split: ModelScan (C13) and sbomqs (SBOM quality).

    python scripts/extra_baselines.py [data_dir] [out_dir]     # needs `modelscan` (pip) and `sbomqs` binary on PATH

ModelScan scans model files statically (nothing is unpickled). sbomqs scores SBOM quality, not correctness; it emits no
taxonomy findings, so the question asked is whether its score separates SBOMs that contain a verification fault
(C01-C04, C12) from SBOMs that do not. Synthetic benchmark; not a detection rate on real devices.
"""
import json
import statistics
import subprocess
import sys
import tempfile
from pathlib import Path

DATA = Path(sys.argv[1] if len(sys.argv) > 1 else "bench/data_v2")
OUT = Path(sys.argv[2] if len(sys.argv) > 2 else "results/v2/test")
MODEL_EXT = {".pt", ".pth", ".pkl", ".ckpt", ".bin"}
SBOM_FAULTS = {"C01", "C02", "C03", "C04", "C12"}


def modelscan(root: Path) -> set:
    out = set()
    for p in sorted(root.rglob("*")):
        if p.is_file() and not p.is_symlink() and p.suffix.lower() in MODEL_EXT:
            with tempfile.TemporaryDirectory() as td:
                rep = Path(td) / "r.json"
                # ModelScan picks its scanner by extension: the benchmark stores raw pickle streams under .pt/.bin names, which its
                # PyTorch scanner skips (it expects a zip container). Scan a copy named .pkl so the pickle scanner applies.
                cp = Path(td) / "model.pkl"
                cp.write_bytes(p.read_bytes())
                subprocess.run(["modelscan", "scan", "-p", str(cp), "-r", "json", "-o", str(rep)], capture_output=True, text=True, cwd=td)
                if rep.exists() and json.loads(rep.read_text())["summary"]["total_issues"] > 0:
                    out.add(str(p.relative_to(root)))
    return out


def sbomqs(sbom: Path) -> float:
    r = subprocess.run(["sbomqs", "score", "--json", str(sbom)], capture_output=True, text=True)
    return json.loads(r.stdout)["files"][0]["sbom_quality_score"]


def main():
    tp = fp = fn = content = 0
    faulty, clean = [], []
    per_bundle = {}
    for b in sorted(DATA.glob("test-*")):
        truth = json.loads((b / "truth.json").read_text())["truth"]
        T = {x["subject"] for x in truth if x["class"] == "C13"}
        content += sum(1 for s in T if s.endswith((":chat_template", ":external_data")))
        P = modelscan(b / "rootfs")
        tp += len(T & P); fp += len(P - T); fn += len(T - P)
        has = any(x["class"] in SBOM_FAULTS for x in truth)
        sc = sbomqs(b / "bom/sbom.cdx.json")      # each bundle's own SBOM file, scored once
        per_bundle[b.name] = {"has_sbom_fault": has, "score": sc}
        (faulty if has else clean).append(sc)
    prec = tp / (tp + fp) if tp + fp else None
    res = {"modelscan_C13": {"tp": tp, "fp": fp, "fn": fn, "chat_template_or_external_data_cases": content, "precision": prec, "recall": tp / (tp + fn) if tp + fn else None},
           "sbomqs": {"per_bundle": per_bundle, "n_faulty_sbom": len(faulty), "n_clean_sbom": len(clean),
                      "mean_score_faulty": statistics.mean(faulty) if faulty else None, "mean_score_clean": statistics.mean(clean) if clean else None,
                      "min_faulty": min(faulty) if faulty else None, "max_faulty": max(faulty) if faulty else None,
                      "min_clean": min(clean) if clean else None, "max_clean": max(clean) if clean else None},
           "versions": {"modelscan": subprocess.run(["modelscan", "--version"], capture_output=True, text=True).stdout.strip(),
                        "sbomqs": json.loads(subprocess.run(["sbomqs", "score", "--json", str(next(DATA.glob("test-*/bom/sbom.cdx.json")))],
                                                           capture_output=True, text=True).stdout)["creation_info"]["version"]}}
    (OUT / "extra_baselines.json").write_text(json.dumps(res, indent=1))
    m, q = res["modelscan_C13"], res["sbomqs"]
    overlap = q["min_faulty"] <= q["max_clean"] and q["min_clean"] <= q["max_faulty"]
    md = ["# Extra real baselines on the synthetic test split", "",
          f"Versions: {res['versions']['modelscan']}; sbomqs {res['versions']['sbomqs']}. Synthetic benchmark, not a detection rate.", "",
          f"- **ModelScan, class C13** ({m['tp'] + m['fn']} ground-truth findings, of which {m['chat_template_or_external_data_cases']} are chat templates or ONNX external data, which it does not target): "
          f"TP {m['tp']}, FP {m['fp']}, FN {m['fn']}. It scans a copy renamed `.pkl`, because its PyTorch scanner skips raw pickle streams under `.pt` / `.bin` names. It cannot emit other classes.",
          f"- **sbomqs** scores SBOM quality and emits no taxonomy findings. Mean score on SBOMs with a verification fault (C01-C04, C12; n={q['n_faulty_sbom']}) {q['mean_score_faulty']:.3f}, without (n={q['n_clean_sbom']}) {q['mean_score_clean']:.3f}; "
          f"ranges [{q['min_faulty']:.3f}, {q['max_faulty']:.3f}] vs [{q['min_clean']:.3f}, {q['max_clean']:.3f}]" + (", which overlap: the quality score does not separate wrong content from right." if overlap else ".")]
    (OUT / "extra_baselines.md").write_text("\n".join(md) + "\n")
    print("\n".join(md))


if __name__ == "__main__":
    main()

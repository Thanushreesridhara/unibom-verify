"""Build the paper's tables and number macros from results/ (no number is typed by hand).

    python paper/gen_tables.py
Writes numbers.tex, tables.tex, tables_perclass.tex, tables_real.tex and tables_audit.tex next to this file.
Synthetic results come from results/v5/test; real-image, post-hoc, EMBA and older real-firmware results from
their own files.
"""
import csv
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "scripts"))
from comparable_classes import COMPARABLE, comparable_counts  # noqa: E402
from stats import wilson  # noqa: E402

RR = HERE.parent / "results"
V5 = RR / "v5"
R = V5 / "test"
J = lambda p: json.load(open(p))
L = lambda t: J(R / f"{t}_test.json")
u, nn, nc = L("unibom"), L("unibom_no_normalize"), L("unibom_no_cross")
b0, b1, b1r, b2, b3, b4, b5 = (L(t) for t in ("b0", "b1_normalized", "b1_raw", "b2", "b3", "b4", "b5"))
f = lambda x: "--" if x is None else f"{x:.3f}"
ms = lambda r: f"{r['runtime_s']['median'] * 1000:.0f}"
total = lambda r, c: r["per_class"][c]["tp"] + r["per_class"][c]["fn"]
write = lambda name, lines: (HERE / name).write_text("\n".join(lines) + "\n")


def ci(k, n):
    if n == 0:
        return "--"
    lo, hi = wilson(k, n)
    return f"{k / n:.2f} [{lo:.2f}, {hi:.2f}]"


# ---- Table: synthetic test split, overall
m = u["micro"]
cu, cb = comparable_counts(u), comparable_counts(b5)
rows = [("UniBOM-Verify", u), ("\\ \\ no normalisation", nn), ("\\ \\ no cross-BOM rules", nc),
        ("B0 schema validator", b0), ("B1 Syft+diff (normalised)", b1), ("B1 Syft+diff (raw)", b1r),
        ("B3 picklescan", b3), ("B4 crypto stand-in", b4), ("B5 union (B1+B3+B4)", b5)]
T = ["\\begin{table*}[t]\\caption{\\footnotesize\\emph{Synthetic} test split: 60 bundles, " f"{m['tp'] + m['fn']}" " ground-truth fault findings "
     "(informational C15 excluded). Micro-averaged over (class, subject) pairs; brackets are 95\\% Wilson intervals. "
     "Comparable-class recall: the classes at least one baseline can emit (C01--C03, C05--C07, C13; "
     f"{cu['n']}" " findings). FNR: share of ground-truth findings missed. ms: median wall-clock per bundle. "
     "Grype (B2) uses real CVE data, not comparable with the synthetic \\texttt{SYN-} advisories, and is omitted.}\\label{tab:overall}",
     "\\small\\setlength{\\tabcolsep}{5pt}\\begin{tabular}{@{}lrrrcccrr@{}}\\toprule",
     "Tool & TP & FP & FN & Precision & Recall & Comparable-class recall & FNR & ms\\\\\\midrule"]
for name, r in rows:
    x, c = r["micro"], comparable_counts(r)
    T.append(f"{name} & {x['tp']} & {x['fp']} & {x['fn']} & {ci(x['tp'], x['tp'] + x['fp'])} & "
             f"{ci(x['tp'], x['tp'] + x['fn'])} & {ci(c['tp'], c['n'])} & {x['fn'] / (x['tp'] + x['fn']):.3f} & {ms(r)}\\\\")
T.append("\\bottomrule\\end{tabular}\\end{table*}")
write("tables.tex", T)

# ---- Table: per class (appendix)
can = set(COMPARABLE)
T = ["\\begin{table}[H]\\caption{Per class, synthetic test split. n: ground-truth findings. UniBOM columns: TP/FP/FN. "
     "B5: true positives of the union baseline (-- : no baseline can emit the class).}\\label{tab:perclass}",
     "\\footnotesize\\begin{tabular}{@{}lrcr@{}}\\toprule", "Class & n & UniBOM TP/FP/FN & B5 TP\\\\\\midrule"]
for c in sorted(u["per_class"]):
    p = u["per_class"][c]
    base = b5["per_class"].get(c, {"tp": 0})["tp"] if c in can else "--"
    T.append(f"{c} & {total(u, c)} & {p['tp']}/{p['fp']}/{p['fn']} & {base}\\\\")
T.append("\\bottomrule\\end{tabular}\\end{table}")
write("tables_perclass.tex", T)

# ---- Table: real container images, as found and after the post-hoc fixes
before = J(V5 / "real_images.json")["images"]
after = J(RR / "v6-posthoc" / "real_images.json")["images"]
piper = J(RR / "v7-posthoc" / "unseen_piper.json")
cru = lambda s: " & ".join(str(s.get(k, 0)) for k in ("CONFIRMED", "REVIEW", "UNVERIFIABLE"))
IMG = [("llamacpp", "llama.cpp server (GGUF)"), ("onnxruntime", "ONNX Runtime server (ONNX)"),
       ("ollama", "Ollama (GGUF)"), ("vllm", "vLLM CPU (safetensors)")]
T = ["\\begin{table}[t]\\caption{\\emph{Real} container images: number of findings per status "
     "(\\textsc{c}onfirmed, \\textsc{r}eview, \\textsc{u}nverifiable). Held out: frozen rules, run once. "
     "Post-hoc: after fixes derived from these images. Piper was not seen before. Most \\textsc{review} findings are the "
     "informational C15 list.}\\label{tab:real}",
     "\\footnotesize\\setlength{\\tabcolsep}{3.5pt}\\begin{tabular}{@{}lrrrrrr@{}}\\toprule",
     "& \\multicolumn{3}{c}{Held out} & \\multicolumn{3}{c}{Post-hoc}\\\\\\cmidrule(lr){2-4}\\cmidrule(l){5-7}",
     "Image (added model) & C & R & U & C & R & U\\\\\\midrule"]
for key, label in IMG:
    T.append(f"{label} & {cru(before[key]['summary'])} & {cru(after[key]['summary'])}\\\\")
T.append(f"\\midrule Piper, unseen (ONNX) & \\multicolumn{{3}}{{c}}{{--}} & {cru(piper['summary'])}\\\\")
T.append("\\bottomrule\\end{tabular}\\end{table}")
write("tables_real.tex", T)


# ---- Table: manual audit, per class
def audit(path):
    out = {}
    for row in csv.DictReader(open(path, encoding="utf-8-sig")):
        v = row["verdict"].strip().upper()
        if v not in ("TP", "FP"):
            continue
        c = out.setdefault(row["class"], {"n": 0, "tp": 0, "low": 0})
        c["n"] += 1
        c["tp"] += v == "TP"
        c["low"] += v == "TP" and row["cause"].strip().startswith("LOW-VALUE")
    return out


audits = [audit(V5 / "real_images_audit_rubric.csv"), audit(RR / "v6-posthoc" / "real_images_audit_rubric.csv"),
          audit(RR / "v7-posthoc" / "unseen_piper_audit.csv")]


def cell(a, c):
    if c not in a:
        return "--"
    x = a[c]
    return f"{x['tp']}/{x['n']}" + (f" ({x['low']})" if x["low"] else "")


def auditable(findings):
    return sum(f["status"] != "UNVERIFIABLE" and f["class"] not in ("C08", "C15") for f in findings)


drawn = [sum(x["n"] for x in a.values()) for a in audits]
pool = [auditable(J(p)["findings"]) for p in (V5 / "real_images.json", RR / "v6-posthoc" / "real_images.json",
                                               RR / "v7-posthoc" / "unseen_piper.json")]
assert drawn[0] < pool[0] and drawn[1:] == pool[1:], "the caption says: a sample, then everything, then everything"
NAMES = {"C01": "Declared item missing", "C03": "Undeclared item", "C05": "Deprecated crypto",
         "C07": "Expired/self-signed cert.", "C09": "Model-runtime mismatch", "C12": "Licence", "C16": "Shadow model"}
T = ["\\begin{table}[t]\\caption{Manual audit of findings on real images (one author, not blinded). "
     "Each cell: findings judged true / findings audited; (k) = k of the true ones are low value, e.g.\\ an old root "
     f"certificate. Held out: random sample of {drawn[0]} of {pool[0]}. Post-hoc and unseen: all auditable findings "
     f"({drawn[1]} and {drawn[2]}). Details in the text.}}\\label{{tab:audit}}",
     "\\footnotesize\\setlength{\\tabcolsep}{3pt}\\begin{tabular}{@{}llccc@{}}\\toprule",
     "Class & Meaning & Held out & Post-hoc & Unseen\\\\\\midrule"]
for c in sorted(set().union(*audits)):
    T.append(f"{c} & {NAMES.get(c, '')} & " + " & ".join(cell(a, c) for a in audits) + "\\\\")
T.append("\\bottomrule\\end{tabular}\\end{table}")
write("tables_audit.tex", T)

# ---- Number macros (\n<key>)
nogen = sum(1 for x in b1["lists"]["fn"] if x[1] == "C02" and x[2].startswith("generic:"))
ex, th = J(R / "extra_baselines.json"), J(R / "cbomkit_theia.json")
rec = J(V5 / "c15_reconciliation.json")  # from python -m scripts.c15_reconcile
assert rec["reconciled"], "C15 count does not reconcile"
px = J(V5 / "pqc_exposure.json")["synthetic_test"]
Ulo, Uhi = (f"{x:.2f}" for x in wilson(cu["tp"], cu["n"]))
Blo, Bhi = (f"{x:.2f}" for x in wilson(cb["tp"], cb["n"]))
ic = u["informational_c15"]
N = {
    "uTP": m["tp"], "uFP": m["fp"], "uFN": m["fn"], "gt": m["tp"] + m["fn"], "uP": f(m["precision"]),
    "uR": f(m["recall"]), "uF": f(m["f1"]), "uFNR": f(u["fnr"]), "uStatus": f(u["status_accuracy"]), "uMed": ms(u),
    "nnFP": nn["micro"]["fp"], "ncTP": nc["micro"]["tp"], "ncLost": nc["micro"]["fn"] - m["fn"],
    "ncStatus": f(nc["status_accuracy"]), "rawFP": b1r["micro"]["fp"], "grypeTP": b2["micro"]["tp"], "grypeFP": b2["micro"]["fp"],
    "cmpN": cu["n"], "cmpU": cu["tp"], "cmpUlo": Ulo, "cmpUhi": Uhi, "cmpB": cb["tp"], "cmpBlo": Blo, "cmpBhi": Bhi,
    "cfourN": total(u, "C04"), "bCtwoN": total(b1, "C02"), "bCtwoTP": b1["per_class"]["C02"]["tp"], "bCtwoGen": nogen,
    "msTP": ex["modelscan_C13"]["tp"], "msN": ex["modelscan_C13"]["tp"] + ex["modelscan_C13"]["fn"],
    "sqFaulty": f"{ex['sbomqs']['mean_score_faulty']:.2f}", "sqClean": f"{ex['sbomqs']['mean_score_clean']:.2f}",
    "theTP": th["tp"], "theN": th["tp"] + th["fn"], "theFP": th["fp"],
    "iTP": ic["tp"], "iFP": ic["fp"], "iFN": ic["fn"], "pqFound": px["assets found"], "pqDecl": px["declared in CBOM"],
    "pqUndecl": px["undeclared"], "pqDeclDev": px["devices_declaring_pqc"],
}

# Real OpenWrt firmware (rules v2) and the held-out Ubuntu Base image (rules v3)
fw1, fw2 = (J(RR / f"real_firmware_{v}.json") for v in ("v1", "v2"))
ho = J(RR / "heldout_v3.json")
v1 = J(RR / "unibom_test.json")["micro"]
N.update({"vTP": v1["tp"], "vGT": v1["tp"] + v1["fn"],
          "rwTwo": fw2["r2_drift"]["tp"], "rwTwoN": fw2["r2_drift"]["truth"], "rwTwoOld": fw1["r2_drift"]["tp"],
          "rwThree": fw2["r3_mutation"]["tp"], "rwThreeN": fw2["r3_mutation"]["truth"], "rwThreeOld": fw1["r3_mutation"]["tp"],
          "hoTP": ho["h2_mutation"]["tp"], "hoN": ho["h2_mutation"]["truth"], "hoPk": ho["dpkg_packages"],
          "hoAlarm": ho["h1_self_consistency"]["false_alarms_confirmed_or_review"]})

# Real container images
dm = J(V5 / "real_drift_mutations.json")
applicable = [x for x in dm["mutations"] if x["outcome"] != "not applicable"]
paths = (V5 / "real_images_c01_paths.md").read_text()
src, allc = re.search(r"source code \(`file#Lnn`\): (\d+) of (\d+)", paths).groups()
times = [v["verify_s"] for v in before.values()]
pm = J(RR / "v7-posthoc" / "unseen_piper_mutations.json")
N.update({"imgDrift": dm["drift"]["matched"], "imgDriftN": dm["drift"]["expected"],
          "imgMut": sum(x["outcome"] == "detected" for x in applicable), "imgMutN": len(applicable),
          "imgTmin": f"{min(times):.1f}", "imgTmax": f"{max(times):.1f}", "cOneSrc": src, "cOneAll": allc,
          "piMut": sum(x["outcome"] == "detected" for x in pm), "piMutN": len(pm), "piT": f"{piper['verify_s']:.1f}"})

# Post-hoc regression runs and the evasion suite
p6 = J(RR / "v6-posthoc" / "test" / "unibom_test.json")["micro"]
p7 = J(RR / "v7-posthoc" / "dev" / "unibom_dev.json")["micro"]
ev = J(RR / "v4" / "evasion.json")["counts"]
N.update({"phTP": p6["tp"], "phFP": p6["fp"], "phFN": p6["fn"], "phDevTP": p7["tp"], "phDevFP": p7["fp"],
          "phDevFN": p7["fn"], "evHit": ev["caught"], "evN": sum(ev.values())})

# EMBA
em = J(RR / "emba" / "emba_compare.json")
es = em["synthetic"]
scope = ("C01", "C02", "C03")
assert all(r["listed_with_right_version"] == r["installed"] and not r["not_installed_but_listed"]
           for r in em["routers"].values()), "the paper says EMBA listed every OpenWrt package correctly"
d = em["drift_23.05.0_to_23.05.5"]
N.update({"emTP": sum(es["per_class"][c]["tp"] for c in scope), "emFP": sum(es["per_class"][c]["fp"] for c in scope),
          "emN": sum(es["per_class"][c]["tp"] + es["per_class"][c]["fn"] for c in scope),
          "emSyft": sum(b1["per_class"][c]["tp"] for c in scope), "emU": sum(u["per_class"][c]["tp"] for c in scope),
          "emSec": f"{es['median_seconds']:.0f}", "emDrift": d["tp"], "emDriftN": d["expected"], "emDriftFP": d["fp"]})

# Coverage: share of the software entries of a real Syft SBOM that could be checked (rules v2/v3)
cv = J(RR / "real_coverage.json")
owc = [100 * v["CONFIRMED"] / sum(v.values()) for k, v in cv.items() if k.startswith("openwrt")]
N.update({"cvOwLo": f"{min(owc):.0f}", "cvOwHi": f"{max(owc):.0f}", "uFPR": f(u["fpr_bundle_class"])})

# Shape of the stratified synthetic split
strata = J(R / "strata_test.json")
assert len(set(strata.values())) == 1
sys.path.insert(0, str(HERE.parent))
from bench.generate import CLEAN_BUNDLES  # noqa: E402
N.update({"bundles": u["n_bundles"], "clean": CLEAN_BUNDLES, "faulty": u["n_bundles"] - CLEAN_BUNDLES,
          "strata": len(strata), "perStratum": next(iter(strata.values()))})

# G7 minimum elements for an SBOM for AI (python3 -m scripts.g7_mapping)
g7 = J(RR / "g7" / "g7_totals.json")
assert g7["by_class"]["REVIEW"] == 0 and sum(g7["by_class"].values()) == g7["elements"]
N.update({"gsTotal": g7["elements"], "gsClusters": g7["clusters"], "gsAuto": g7["by_class"]["AUTOMATED"],
          "gsPartial": g7["automated_only_in_part"], "gsDesign": g7["by_class"]["UNVERIFIABLE BY DESIGN"],
          "gsNot": g7["by_class"]["NOT CHECKED"]})

write("numbers.tex", [f"\\newcommand{{\\n{k}}}{{{v}}}" for k, v in N.items()])
for k, v in N.items():
    print(k, v)

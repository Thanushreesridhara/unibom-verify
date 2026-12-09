"""Build paper/tables.tex and paper/numbers.tex from results/*_test.json (no number is typed by hand)."""
import json
from pathlib import Path

RR = Path(__file__).resolve().parent.parent / "results"
R = RR / "v2" / "test"          # v2 test split (rules-frozen-v2); v1 results stay in results/
L = lambda t: json.load(open(R / f"{t}_test.json"))
u, nn, nc = L("unibom"), L("unibom_no_normalize"), L("unibom_no_cross")
b1, b1r, b2, b3, b4, b5, b0 = (L(t) for t in ("b1_normalized", "b1_raw", "b2", "b3", "b4", "b5", "b0"))
f = lambda x: "--" if x is None else f"{x:.3f}"
ms = lambda r: f"{r['runtime_s']['median'] * 1000:.0f}"

# Table: overall (95% Wilson intervals for precision, recall and comparable-class recall)
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
from stats import wilson
from comparable_classes import comparable_counts
def ci(k, n):
    if n == 0:
        return "--"
    lo, hi = wilson(k, n)
    return f"{k / n:.2f} [{lo:.2f}, {hi:.2f}]"
rows = [("UniBOM-Verify", u), ("\\ \\ no normalisation", nn), ("\\ \\ no cross-BOM rules", nc),
        ("B0 schema validator", b0), ("B1 Syft+diff (normalised)", b1), ("B1 Syft+diff (raw)", b1r),
        ("B2 Grype (real CVE data)", b2), ("B3 picklescan", b3), ("B4 crypto stand-in", b4), ("B5 union (B1+B3+B4)", b5)]
T = ["\\begin{table*}[t]\\caption{Test split (60 synthetic bundles, 94 ground-truth fault findings; informational C15 reported separately). Micro-averaged over (class, subject) pairs; brackets are 95\\% Wilson intervals (precision over emitted findings, recall over ground truth). Comparable-class recall covers the classes where at least one baseline can emit findings (C01--C03, C05--C07, C13; 51 findings). FPR: share of (bundle, class) pairs with no ground truth that received a finding. Status accuracy is in the text. Median ms: wall-clock per bundle.}\\label{tab:overall}",
     "\\small\\begin{tabular}{@{}lrrrccrrr@{}}\\toprule", "Tool & TP & FP & FN & Precision & Recall & Comparable-class recall & FPR & ms\\\\\\midrule"]
for n, r in rows:
    m = r["micro"]; cc = comparable_counts(r)
    T.append(f"{n} & {m['tp']} & {m['fp']} & {m['fn']} & {ci(m['tp'], m['tp'] + m['fp'])} & {ci(m['tp'], m['tp'] + m['fn'])} & {ci(cc['tp'], cc['n'])} & {f(r['fpr_bundle_class'])} & {ms(r)}\\\\")
T += ["\\bottomrule\\end{tabular}\\end{table*}", ""]

# Table: per class
cls = sorted(u["per_class"])
T += ["\\begin{table}[t]\\caption{Per-class results on the test split (synthetic). n: ground-truth findings. UniBOM columns: TP/FP/FN. Union: TP of B5. -- : no baseline can emit the class.}\\label{tab:perclass}",
      "\\small\\begin{tabular}{@{}lrcr@{}}\\toprule", "Class & n & UniBOM TP/FP/FN & B5 TP\\\\\\midrule"]
can = {"C01", "C02", "C03", "C05", "C06", "C07", "C13"}
for c in cls:
    p = u["per_class"][c]
    n = p["tp"] + p["fn"]
    b = b5["per_class"].get(c, {"tp": 0})["tp"] if c in can else None
    T.append(f"{c} & {n} & {p['tp']}/{p['fp']}/{p['fn']} & {'--' if b is None else b}\\\\")
T += ["\\bottomrule\\end{tabular}\\end{table}", ""]

# Table: topic-level mapping to published guidance (mapping, not compliance)
Tmain = T; T = []
MAP = [("SBOM minimum elements~\\cite{ntia2021minimum}", ["C01","C02","C03","C12"]),
       ("IoT baseline, inventory and vulnerability handling~\\cite{nistir8425}", ["C03","C04"]),
       ("Cryptography inventory (CBOM)", ["C05","C06","C07","C14"]),
       ("Post-quantum transition~\\cite{nistfips203,nistir8547}", ["C18"]),
       ("AI model transparency (AI-BOM)", ["C08","C09","C10","C11","C13","C16","C17"])]
T += ["\\begin{table}[t]\\caption{Topic-level mapping of finding classes to published guidance (synthetic test split). This is a mapping of which findings give evidence on a topic, not a compliance claim. n: ground-truth findings.}\\label{tab:map}",
      "\\small\\begin{tabularx}{\\columnwidth}{@{}p{0.40\\columnwidth}p{0.30\\columnwidth}rr@{}}\\toprule", "Topic & Classes & n & TP/FP\\\\\\midrule"]
for name, cs in MAP:
    tp = sum(u["per_class"][c]["tp"] for c in cs); fp = sum(u["per_class"][c]["fp"] for c in cs)
    fn = sum(u["per_class"][c]["fn"] for c in cs)
    T.append(f"{name} & {', '.join(cs)} & {tp+fn} & {tp}/{fp}\\\\")
ic = u["informational_c15"]
T.append(f"Post-quantum migration planning, informational & C15 & {ic['tp']+ic['fn']} & {ic['tp']}/{ic['fp']}\\\\")
T += ["\\bottomrule\\end{tabularx}\\end{table}", ""]
(Path(__file__).parent / "tables.tex").write_text("\n".join(Tmain))
(Path(__file__).parent / "tables_map.tex").write_text("\n".join(T))

px = json.load(open(RR / "v2" / "pqc_exposure.json"))
sx, rx = px["synthetic_v2_test"], px["real_openwrt"]
v1 = json.load(open(RR / "unibom_test.json"))
fw1, fw2 = (json.load(open(RR / f"real_firmware_{v}.json")) for v in ("v1", "v2"))
ad1, ad2 = (json.load(open(RR / f"adversarial_{v}.json"))["cases"] for v in ("v1", "v2"))
m = u["micro"]
N = {
    "uTP": m["tp"], "uFP": m["fp"], "uFN": m["fn"], "uP": f(m["precision"]), "uR": f(m["recall"]), "uF": f(m["f1"]),
    "uStatus": f(u["status_accuracy"]), "uMed": ms(u), "uPnn": f"{u['runtime_s']['p95'] * 1000:.0f}",
    "nnFP": nn["micro"]["fp"], "nnFN": nn["micro"]["fn"], "nnTP": nn["micro"]["tp"],
    "ncTP": nc["micro"]["tp"], "ncFN": nc["micro"]["fn"],
    "bvTP": b5["micro"]["tp"], "bvFN": b5["micro"]["fn"], "bvR": f(b5["micro"]["recall"]),
    "gt": m["tp"] + m["fn"], "iTP": u["informational_c15"]["tp"], "iFP": u["informational_c15"]["fp"], "iFN": u["informational_c15"]["fn"],
    "vTP": v1["micro"]["tp"], "vFP": v1["micro"]["fp"], "vFN": v1["micro"]["fn"], "vGT": v1["micro"]["tp"] + v1["micro"]["fn"],
    "rwTwo": fw2["r2_drift"]["tp"], "rwTwoN": fw2["r2_drift"]["truth"], "rwThree": fw2["r3_mutation"]["tp"], "rwThreeN": fw2["r3_mutation"]["truth"],
    "rwTwoOld": fw1["r2_drift"]["tp"], "rwThreeOld": fw1["r3_mutation"]["tp"],
    "advHit": sum(1 for c in ad2 if c["id"].startswith("A") and c["detected"]), "advN": sum(1 for c in ad2 if c["id"].startswith("A")),
    "advOld": sum(1 for c in ad1 if c["id"].startswith("A") and c["detected"]),
    "pqDev": sx["devices"], "pqFound": sx["assets found"], "pqCert": sx["certificate keys"], "pqCfg": sx["config entries"], "pqDecl": sx["declared in CBOM"], "pqUndecl": sx["undeclared"], "pqDeclDev": sx["devices_declaring_pqc"], "pqRealN": len(rx), "pqRealCerts": sorted({c["detail"].split("(")[-1].rstrip(")") for v in rx.values() for c in v["c15"]})[0],
    "rwCtwo": fw2["r2_drift"]["truth_by_class"]["C02"], "rwCone": fw2["r2_drift"]["truth_by_class"]["C01"], "rwCthree": fw2["r2_drift"]["truth_by_class"]["C03"],
    "syftMed": f"{b1['runtime_s']['median'] * 1000:.0f}", "rawFP": b1r["micro"]["fp"], "grypeFP": b2["micro"]["fp"],
}
(Path(__file__).parent / "numbers.tex").write_text("".join(f"\\newcommand{{\\n{k}}}{{{v}}}\n" for k, v in N.items()))
print(N)

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from bench.evaluate import figure   # redraw the per-class recall figure from the v2 result files
figure({"unibom": u, "b5": b5}, "test", Path(__file__).parent / "fig_recall_test.pdf")

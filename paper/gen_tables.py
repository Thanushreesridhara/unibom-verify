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
from comparable_classes import comparable_counts, COMPARABLE
def ci(k, n):
    if n == 0:
        return "--"
    lo, hi = wilson(k, n)
    return f"{k / n:.2f} [{lo:.2f}, {hi:.2f}]"
rows = [("UniBOM-Verify", u), ("\\ \\ no normalisation", nn), ("\\ \\ no cross-BOM rules", nc),
        ("B0 schema validator", b0), ("B1 Syft+diff (normalised)", b1), ("B1 Syft+diff (raw)", b1r),
        ("B2 Grype (real CVE data)", b2), ("B3 picklescan", b3), ("B4 crypto stand-in", b4), ("B5 union (B1+B3+B4)", b5)]
T = ["\\begin{table*}[t]\\caption{Test split (60 synthetic bundles, 94 ground-truth fault findings; informational C15 reported separately). Micro-averaged over (class, subject) pairs; brackets are 95\\% Wilson intervals (precision over emitted findings, recall over ground truth). Comparable-class recall covers the classes where at least one baseline can emit findings (C01--C03, C05--C07, C13; 51 findings). FPR: share of (bundle, class) pairs with no ground truth that received a finding; FP/bundle: false positives per bundle. FPR is not comparable across tools with different class scopes. Status accuracy is in the text. Median ms: wall-clock per bundle. $^\\dagger$Grype uses a real CVE database and reports @@G@@ matches, which are not comparable with the synthetic \\texttt{SYN-} advisories, so its counts are not shown.}\\label{tab:overall}".replace("@@G@@", str(b2["micro"]["fp"])),
     "\\small\\setlength{\\tabcolsep}{4.5pt}\\begin{tabular}{@{}lrrrccrrrr@{}}\\toprule", "Tool & TP & FP & FN & Precision & Recall & Comparable-class recall & FPR & FP/bundle & ms\\\\\\midrule"]
for n, r in rows:
    m = r["micro"]; cc = comparable_counts(r)
    if r is b2:
        T.append(f"{n}$^\\dagger$ & -- & -- & -- & -- & -- & -- & -- & -- & {ms(r)}\\\\")
        continue
    T.append(f"{n} & {m['tp']} & {m['fp']} & {m['fn']} & {ci(m['tp'], m['tp'] + m['fp'])} & {ci(m['tp'], m['tp'] + m['fn'])} & {ci(cc['tp'], cc['n'])} & {f(r['fpr_bundle_class'])} & {m['fp'] / r['n_bundles']:.2f} & {ms(r)}\\\\")
T += ["\\bottomrule\\end{tabular}\\end{table*}", ""]

# Table: per class (appendix)
Toverall = T; T = []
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
T += ["\\begin{table}[H]\\caption{Topic-level mapping of finding classes to published guidance (synthetic test split). This is a mapping of which findings give evidence on a topic, not a compliance claim. n: ground-truth findings.}\\label{tab:map}",
      "\\small\\begin{tabularx}{\\columnwidth}{@{}p{0.40\\columnwidth}p{0.30\\columnwidth}rr@{}}\\toprule", "Topic & Classes & n & TP/FP\\\\\\midrule"]
for name, cs in MAP:
    tp = sum(u["per_class"][c]["tp"] for c in cs); fp = sum(u["per_class"][c]["fp"] for c in cs)
    fn = sum(u["per_class"][c]["fn"] for c in cs)
    T.append(f"{name} & {', '.join(cs)} & {tp+fn} & {tp}/{fp}\\\\")
ic = u["informational_c15"]
T.append(f"Post-quantum migration planning, informational & C15 & {ic['tp']+ic['fn']} & {ic['tp']}/{ic['fp']}\\\\")
T += ["\\bottomrule\\end{tabularx}\\end{table}", ""]
(Path(__file__).parent / "tables.tex").write_text("\n".join(Toverall))
(Path(__file__).parent / "tables_perclass.tex").write_text("\n".join(Tmain))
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

# --- v3 additions: comparable classes, baseline analysis, extra baselines, held-out image, resources, coverage
cu, cb = comparable_counts(u), comparable_counts(b5)
Ulo, Uhi = (f"{x:.2f}" for x in wilson(cu["tp"], cu["n"])); Blo, Bhi = (f"{x:.2f}" for x in wilson(cb["tp"], cb["n"]))
b1c = lambda c: b1["per_class"].get(c, {"tp": 0, "fn": 0})
generic_fn = sum(1 for x in b1["lists"]["fn"] if x[1] == "C02" and x[2].startswith("generic:"))
ex = json.load(open(R / "extra_baselines.json"))
ho = json.load(open(RR / "heldout_v3.json"))
rr = json.load(open(RR / "real_resources.json")); cv = json.load(open(RR / "real_coverage.json"))
ow = [v for k, v in rr.items() if k.startswith("openwrt")]; ps = rr["python-3.12-slim"]
rng = lambda xs, nd=2: (f"{min(xs):.{nd}f}" if f"{min(xs):.{nd}f}" == f"{max(xs):.{nd}f}" else f"{min(xs):.{nd}f}--{max(xs):.{nd}f}")
owc = [100 * v["CONFIRMED"] / sum(v.values()) for k, v in cv.items() if k.startswith("openwrt")]
owu = [100 * v.get("UNVERIFIABLE", 0) / sum(v.values()) for k, v in cv.items() if k.startswith("openwrt")]
cbN = sum(u["per_class"][c]["tp"] + u["per_class"][c]["fn"] for c in ("C09", "C14", "C18"))
cmpSet = ", ".join(f"{c}~{u['per_class'][c]['tp'] + u['per_class'][c]['fn']}" for c in COMPARABLE)
N2 = {"cmpSet": cmpSet, "cfourN": u["per_class"]["C04"]["tp"] + u["per_class"]["C04"]["fn"], "cmpN": cu["n"], "cmpU": cu["tp"], "cmpUlo": Ulo, "cmpUhi": Uhi, "cmpB": cb["tp"], "cmpBlo": Blo, "cmpBhi": Bhi,
      "cmpBone": comparable_counts(b1)["tp"],
      "bCtwoN": b1c("C02")["tp"] + b1c("C02")["fn"], "bCtwoTP": b1c("C02")["tp"], "bCtwoGen": generic_fn,
      "bConeN": b1c("C01")["tp"] + b1c("C01")["fn"], "bConeTP": b1c("C01")["tp"],
      "cbN": cbN, "msTP": ex["modelscan_C13"]["tp"], "msN": ex["modelscan_C13"]["tp"] + ex["modelscan_C13"]["fn"],
      "sqFaulty": f"{ex['sbomqs']['mean_score_faulty']:.2f}", "sqClean": f"{ex['sbomqs']['mean_score_clean']:.2f}",
      "hoTP": ho["h2_mutation"]["tp"], "hoN": ho["h2_mutation"]["truth"], "hoFP": ho["h2_mutation"]["fp"], "hoPk": ho["dpkg_packages"],
      "hoAlarm": ho["h1_self_consistency"]["false_alarms_confirmed_or_review"],
      "rvT": rng([v["verify_s_median"] for v in ow]), "rvPs": f"{ps['verify_s_median']:.2f}",
      "rvM": rng([v["verify_peak_rss_mib"] for v in list(ow) + [ps]], 0), "rsT": rng([v["syft_s_median"] for v in list(ow) + [ps]], 1),
      "rsM": rng([v["syft_peak_rss_mib"] for v in list(ow) + [ps]], 0), "ruT": rng([v["unpack_s_median"] for v in ow]),
      "cvOwC": rng(owc, 1), "cvOwU": rng(owu, 1), "cvPsC": f"{100 * cv['python-3.12-slim']['CONFIRMED'] / sum(cv['python-3.12-slim'].values()):.1f}"}
ub = rr["ubuntu-base-22.04.5-arm64"]; ubc = cv["ubuntu-base-22.04.5-arm64"]; ubt = sum(ubc.values())
rec = json.load(open(RR / "v2" / "c15_reconciliation.json"))    # from python -m scripts.c15_reconcile
assert rec["reconciled"], "C15 count does not reconcile"
b5fn = {c: b5["per_class"][c]["fn"] for c in COMPARABLE}
assert sum(b5fn.values()) == cb["fn"]
N2.update({"ubC": f"{100 * ubc.get('CONFIRMED', 0) / ubt:.1f}", "ubR": f"{100 * ubc.get('REVIEW', 0) / ubt:.1f}", "ubU": f"{100 * ubc.get('UNVERIFIABLE', 0) / ubt:.1f}", "ubEntries": ubt,
           "ubT": f"{ub['verify_s_median']:.2f}", "ubM": f"{ub['verify_peak_rss_mib']:.0f}", "ubSyT": f"{ub['syft_s_median']:.2f}", "ubSyM": f"{ub['syft_peak_rss_mib']:.0f}",
           "pqSix": rec["rsa_below_2048"], "pqDevTruth": rec["device_assets_reported_as_c15"], "pqSum": rec["naive_sum"], "bvMiss": cb["fn"], "bvMissOne": b5fn["C01"], "bvMissTwo": b5fn["C02"], "bvMissThree": b5fn["C03"]})
th = json.load(open(R / "cbomkit_theia.json"))
N2.update({"theTP": th["tp"], "theN": th["tp"] + th["fn"], "theFP": th["fp"], "theFPb": th["without_selfsigned_rule"]["fp"], "theTPb": th["without_selfsigned_rule"]["tp"]})
N.update(N2)
(Path(__file__).parent / "numbers.tex").write_text("".join(f"\\newcommand{{\\n{k}}}{{{v}}}\n" for k, v in N.items()))
print(N)

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from bench.evaluate import figure   # redraw the per-class recall figure from the v2 result files
figure({"unibom": u, "b5": b5}, "test", Path(__file__).parent / "fig_recall_test.pdf")

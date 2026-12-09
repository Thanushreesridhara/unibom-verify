"""Draw paper/fig_v1_v2.pdf (initial vs revised rules) from results/*.json."""
import json
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

R = Path(__file__).resolve().parent.parent / "results"
v1 = json.load(open(R / "unibom_test.json"))["micro"]; v2 = json.load(open(R / "v2/test/unibom_test.json"))["micro"]
f1, f2 = (json.load(open(R / f"real_firmware_{v}.json")) for v in ("v1", "v2"))
a1, a2 = (json.load(open(R / f"adversarial_{v}.json"))["cases"] for v in ("v1", "v2"))
adv = lambda a: (sum(c["detected"] for c in a if c["id"].startswith("A")), sum(1 for c in a if c["id"].startswith("A")))
rows = [("Synthetic\ntest", v1["tp"], v1["tp"] + v1["fn"], v2["tp"], v2["tp"] + v2["fn"]),
        ("OpenWrt:\nversion drift", f1["r2_drift"]["tp"], f1["r2_drift"]["truth"], f2["r2_drift"]["tp"], f2["r2_drift"]["truth"]),
        ("OpenWrt:\nmutated SBOM", f1["r3_mutation"]["tp"], f1["r3_mutation"]["truth"], f2["r3_mutation"]["tp"], f2["r3_mutation"]["truth"]),
        ("Dev. evasion\ncases", *adv(a1), *adv(a2))]
fig, ax = plt.subplots(figsize=(3.4, 2.3)); x = range(len(rows)); w = 0.38
b1 = ax.bar([i - w / 2 for i in x], [100 * r[1] / r[2] for r in rows], w, label="initial rules", color="#9aa5b1")
b2 = ax.bar([i + w / 2 for i in x], [100 * r[3] / r[4] for r in rows], w, label="revised rules", color="#1f6f8b")
for bars, idx in ((b1, (1, 2)), (b2, (3, 4))):
    for b, r in zip(bars, rows):
        ax.text(b.get_x() + b.get_width() / 2, b.get_height() + 1.5, f"{r[idx[0]]}/{r[idx[1]]}", ha="center", fontsize=4.8, clip_on=False)
ax.set_xticks(list(x)); ax.set_xticklabels([r[0] for r in rows], fontsize=6); ax.set_ylabel("Findings detected (%)", fontsize=7); ax.set_ylim(0, 100); ax.set_yticks([0, 25, 50, 75, 100])
ax.tick_params(axis="y", labelsize=6); ax.legend(fontsize=6, loc="upper center", ncol=2, frameon=False, bbox_to_anchor=(0.5, -0.22))
for s in ("top", "right"):
    ax.spines[s].set_visible(False)
fig.tight_layout(); fig.savefig(Path(__file__).parent / "fig_v1_v2.pdf")

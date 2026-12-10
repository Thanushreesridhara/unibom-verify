"""RSA/PQC exposure readout: aggregate over the v2 synthetic test split, and an observation on the unpacked real OpenWrt images.

    python -m scripts.pqc_readout                                  # v2 data, writes results/v2/pqc_exposure.{json,md}
    python -m scripts.pqc_readout bench/data_v4 results/v4         # synthetic split only (no real images)

Observation, not a detection rate. Quantum-vulnerable here means public-key algorithms (RSA, EC, DH); this is migration-planning
information, not a claim that they are broken today. Synthetic data is labelled synthetic.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from bench.generate import REF_DATE  # noqa: E402
from unibom.verify import verify  # noqa: E402

keys = {"assets_found_total": "assets found", "certificate_keys": "certificate keys", "config_entries": "config entries",
        "declared_in_cbom": "declared in CBOM", "undeclared": "undeclared", "rsa_below_2048": "RSA < 2048 (C06)"}
agg = {v: 0 for v in keys.values()}
n = pqc = 0
DATA = ROOT / (sys.argv[1] if len(sys.argv) > 1 else "bench/data_v2")
DEST = ROOT / (sys.argv[2] if len(sys.argv) > 2 else "results/v2")
REAL = len(sys.argv) <= 1          # the OpenWrt observation belongs to the v2 rules and is not repeated for other runs
for b in sorted(DATA.glob("test-*")):
    p = verify(b, None, REF_DATE).pqc
    n += 1
    pqc += bool(p["pqc_declared"])
    for k, v in keys.items():
        agg[v] += p[k]
synthetic = {"devices": n, **agg, "devices_declaring_pqc": pqc}

real = {}
for b in [ROOT / "data/real/bundles" / k for k in ("x86-23.05.0", "x86-23.05.5", "ath79-23.05.5") if REAL]:
    if not (b / "rootfs").is_dir():
        continue
    r = verify(b, None, REF_DATE)
    real[b.name] = {"summary": r.pqc,
                    "c15": [{"subject": f.subject, "detail": f.message.split(": informational")[0]} for f in r.findings if f.cls == "C15"]}
key = "synthetic_v2_test" if REAL else "synthetic_test"
out = {key: synthetic, "real_openwrt": real}
d = DEST
(d / "pqc_exposure.json").write_text(json.dumps(out, indent=1))
L = ["# RSA/PQC exposure readout", "",
     "Quantum-vulnerable = RSA, elliptic-curve and DH public-key algorithms; migration-planning information, not a claim that they are broken today.",
     "", f"## Synthetic test split ({n} devices, synthetic)", "", "| " + " | ".join(synthetic) + " |", "|" + "---|" * len(synthetic),
     "| " + " | ".join(str(v) for v in synthetic.values()) + " |"]
if real:
    L += ["", "## Real OpenWrt images (observation, no CBOM declared)", ""]
for k, v in real.items():
    L.append(f"- **{k}**: found {v['summary']['assets_found_total']} ({'; '.join(c['subject'] + ': ' + c['detail'] for c in v['c15']) or 'none'})")
(d / "pqc_exposure.md").write_text("\n".join(L) + "\n")
print("\n".join(L))

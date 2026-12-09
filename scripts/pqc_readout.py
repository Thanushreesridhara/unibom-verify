"""RSA/PQC exposure readout: aggregate over the v2 synthetic test split, and an observation on the unpacked real OpenWrt images.

    python -m scripts.pqc_readout       # writes results/v2/pqc_exposure.{json,md}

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
for b in sorted((ROOT / "bench/data_v2").glob("test-*")):
    p = verify(b, None, REF_DATE).pqc
    n += 1
    pqc += bool(p["pqc_declared"])
    for k, v in keys.items():
        agg[v] += p[k]
synthetic = {"devices": n, **agg, "devices_declaring_pqc": pqc}

real = {}
for b in [ROOT / "data/real/bundles" / k for k in ("x86-23.05.0", "x86-23.05.5", "ath79-23.05.5")]:
    if not (b / "rootfs").is_dir():
        continue
    r = verify(b, None, REF_DATE)
    real[b.name] = {"summary": r.pqc,
                    "c15": [{"subject": f.subject, "detail": f.message.split(": informational")[0]} for f in r.findings if f.cls == "C15"]}
out = {"synthetic_v2_test": synthetic, "real_openwrt": real}
d = ROOT / "results/v2"
(d / "pqc_exposure.json").write_text(json.dumps(out, indent=1))
L = ["# RSA/PQC exposure readout", "",
     "Quantum-vulnerable = RSA, elliptic-curve and DH public-key algorithms; migration-planning information, not a claim that they are broken today.",
     "", f"## Synthetic v2 test split ({n} devices, synthetic)", "", "| " + " | ".join(synthetic) + " |", "|" + "---|" * len(synthetic),
     "| " + " | ".join(str(v) for v in synthetic.values()) + " |", "", "## Real OpenWrt images (observation, no CBOM declared)", ""]
for k, v in real.items():
    L.append(f"- **{k}**: found {v['summary']['assets_found_total']} ({'; '.join(c['subject'] + ': ' + c['detail'] for c in v['c15']) or 'none'})")
(d / "pqc_exposure.md").write_text("\n".join(L) + "\n")
print("\n".join(L))

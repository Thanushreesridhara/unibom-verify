"""Reconcile the C15 totals: findings vs device assets vs CBOM entries (synthetic test split).

    python -m scripts.c15_reconcile [results_dir]      # default results/v2; writes <results_dir>/c15_reconciliation.{json,md}

Reads only committed result files. Exits 1 if the totals do not reconcile, which would point to a bug.

How the rule counts (unibom/verify.py): one C15 finding per certificate file and per configuration entry with
quantum-vulnerable public-key material, plus one per CBOM algorithm or certificate entry of that kind. An asset that is both
on the device and declared therefore gives two findings. RSA below 2048 bits is a C06 and is not repeated as C15, but the
exposure summary still counts it as a device asset.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main(results: Path) -> int:
    data = json.loads((results / "pqc_exposure.json").read_text())
    exposure = data.get("synthetic_test") or data["synthetic_v2_test"]
    run = json.loads((results / "test" / "unibom_test.json").read_text())
    c15 = run["informational_c15"]
    findings = c15["tp"] + c15["fp"]
    found, certs, cfgs = exposure["assets found"], exposure["certificate keys"], exposure["config entries"]
    declared, weak = exposure["declared in CBOM"], exposure["RSA < 2048 (C06)"]
    # independent check: C06 findings on certificate files (not on CBOM entries) in the same run
    c06_certs = [x for x in run["lists"]["tp"] if x[1] == "C06" and x[2].endswith(".pem") and not x[2].startswith("cbom")]
    device_c15 = found - weak
    checks = {
        "device assets = certificate keys + configuration entries": found == certs + cfgs,
        "RSA < 2048 assets = C06 certificate findings in the same run": weak == len(c06_certs),
        "C15 findings = (device assets - RSA < 2048) + CBOM entries": findings == device_c15 + declared,
    }
    out = {"c15_findings": findings, "c15_tp": c15["tp"], "c15_fp": c15["fp"], "c15_fn": c15["fn"], "device_assets": found,
           "certificate_keys": certs, "config_entries": cfgs, "rsa_below_2048": weak, "device_assets_reported_as_c15": device_c15,
           "cbom_entries": declared, "naive_sum": found + declared, "difference": found + declared - findings,
           "rsa_below_2048_subjects": [f"{x[0]}:{x[2]}" for x in c06_certs], "checks": checks, "reconciled": all(checks.values())}
    lines = ["# C15 reconciliation (synthetic test split)", "",
             f"Device assets: {found} = {certs} certificate keys + {cfgs} configuration entries",
             f"CBOM entries: {declared}",
             f"C15 findings: {findings} ({c15['tp']} TP, {c15['fp']} FP, {c15['fn']} FN)", "",
             f"{found} + {declared} = {found + declared}, which is {found + declared - findings} more than {findings}.",
             f"Reason: {weak} device asset(s) with an RSA key below 2048 bits ({', '.join(out['rsa_below_2048_subjects'])}) "
             "is reported as C06 and not repeated as C15.",
             f"So: ({found} - {weak}) + {declared} = {device_c15} + {declared} = {device_c15 + declared}.", "", "## Checks", ""]
    lines += [f"- {'ok' if ok else 'FAILED'}: {name}" for name, ok in checks.items()]
    if not out["reconciled"]:
        lines += ["", "NOT RECONCILED: the data do not explain the totals. Treat this as a possible bug."]
    (results / "c15_reconciliation.json").write_text(json.dumps(out, indent=1) + "\n")
    (results / "c15_reconciliation.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))
    return 0 if out["reconciled"] else 1


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "results" / "v2"))

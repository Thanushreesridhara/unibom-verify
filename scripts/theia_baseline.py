"""Extra baseline for C05-C07: CBOMkit-theia (container image, v1.3.0) run on each test rootfs, plus a thin adapter.

    python scripts/theia_baseline.py [data_dir] [out_dir]     # needs Docker and `docker pull ghcr.io/cbomkit/cbomkit-theia:latest`

Command per bundle: docker run --rm --mount type=bind,source=<rootfs>,target=/scan,readonly IMAGE dir /scan --spec-version 1.6
Theia emits a CBOM, not findings, so the adapter below (written here, not part of Theia) turns assets into findings:
  C06: algorithm asset RSA-<n> with n < 2048 (or EC curve < 224 bits), subject = file location;
  C07: certificate notValidAfter before the reference date, or subjectName == issuerName (Theia has no CA flag, so a
       self-signed CA certificate is also flagged); subject = file location;
  C05: certificate signature algorithm asset named with MD5 or SHA-1, subject = "<location>:signature".
Theia does not read the benchmark's key-value TLS configuration (it targets OpenSSL configuration files), so config-based C05 is not emitted.
Synthetic benchmark; not a detection rate on real devices.
"""
import json
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from bench.generate import REF_DATE  # noqa: E402

IMAGE = "ghcr.io/cbomkit/cbomkit-theia:latest"
DATA = Path(sys.argv[1] if len(sys.argv) > 1 else "bench/data_v2")
OUT = Path(sys.argv[2] if len(sys.argv) > 2 else "results/v2/test")
CLASSES = ("C05", "C06", "C07")


def run_theia(rootfs: Path) -> dict:
    r = subprocess.run(["docker", "run", "--rm", "--mount", f"type=bind,source={rootfs.resolve()},target=/scan,readonly",
                        IMAGE, "dir", "/scan", "--spec-version", "1.6"], capture_output=True, text=True, timeout=300)
    return json.loads(r.stdout) if r.returncode == 0 and r.stdout.strip() else {"components": []}


def adapt(cbom: dict, selfsigned: bool = True) -> set:
    out = set()
    for c in cbom.get("components", []):
        cp = c.get("cryptoProperties", {})
        locs = [o["location"].lstrip("/") for o in c.get("evidence", {}).get("occurrences", [])]
        name = c.get("name", "")
        for loc in locs:
            if cp.get("assetType") == "algorithm":
                m = re.fullmatch(r"RSA-(\d+)", name)
                if m and int(m.group(1)) < 2048:
                    out.add(("C06", loc))
                m = re.fullmatch(r"ECDSA-secp(\d+)\w*", name)
                if m and int(m.group(1)) < 224:
                    out.add(("C06", loc))
                if re.search(r"(?i)(md5|sha-?1)\b", name) and "-" in name and not name.upper().startswith("SHA"):
                    out.add(("C05", f"{loc}:signature"))
            if cp.get("assetType") == "certificate":
                p = cp.get("certificateProperties", {})
                na = p.get("notValidAfter")
                if na and datetime.fromisoformat(na.replace("Z", "+00:00")) < REF_DATE:
                    out.add(("C07", loc))
                if selfsigned and p.get("subjectName") and p.get("subjectName") == p.get("issuerName"):
                    out.add(("C07", loc))
    return out


def main():
    tp = fp = fn = 0
    config_c05 = 0
    per = {c: [0, 0, 0] for c in CLASSES}
    per2 = {c: [0, 0, 0] for c in CLASSES}   # variant without the self-signed rule
    for b in sorted(DATA.glob("test-*")):
        truth = {(x["class"], x["subject"]) for x in json.loads((b / "truth.json").read_text())["truth"] if x["class"] in CLASSES}
        config_c05 += sum(1 for c, s in truth if c == "C05" and s.startswith("etc/") and not s.endswith(":signature"))
        cb = run_theia(b / "rootfs")
        for P, acc in ((adapt(cb), per), (adapt(cb, False), per2)):
            for k in truth | P:
                acc[k[0]][0 if k in truth and k in P else 1 if k in P else 2] += 1
    tp, fp, fn = (sum(v[i] for v in per.values()) for i in range(3))
    tp2, fp2, fn2 = (sum(v[i] for v in per2.values()) for i in range(3))
    img = subprocess.run(["docker", "image", "inspect", IMAGE, "--format", "{{.Id}}"], capture_output=True, text=True).stdout.strip()
    res = {"tool": "cbomkit-theia v1.3.0 + adapter", "image_id": img, "classes": CLASSES,
           "per_class": {c: dict(tp=v[0], fp=v[1], fn=v[2]) for c, v in per.items()},
           "without_selfsigned_rule": {"tp": tp2, "fp": fp2, "fn": fn2, "per_class": {c: dict(tp=v[0], fp=v[1], fn=v[2]) for c, v in per2.items()}},
           "tp": tp, "fp": fp, "fn": fn, "recall": tp / (tp + fn) if tp + fn else None, "precision": tp / (tp + fp) if tp + fp else None}
    (OUT / "cbomkit_theia.json").write_text(json.dumps(res, indent=1))
    u = json.load(open(OUT / "unibom_test.json"))["per_class"]; b4 = json.load(open(OUT / "b4_test.json"))["per_class"]
    S = lambda d: tuple(sum(d.get(c, {}).get(k, 0) for c in CLASSES) for k in ("tp", "fp", "fn"))
    md = ["# CBOMkit-theia as an extra baseline for C05-C07 (synthetic test split)", "",
          f"Image {IMAGE}, version 1.3.0, id `{img}`. Command per bundle: `docker run --rm --mount type=bind,source=<rootfs>,target=/scan,readonly {IMAGE} dir /scan --spec-version 1.6`; "
          "findings come from the adapter in `scripts/theia_baseline.py` (Theia emits a CBOM, not findings).", "",
          "| Tool | TP | FP | FN |", "|---|---|---|---|",
          f"| UniBOM-Verify | {S(u)[0]} | {S(u)[1]} | {S(u)[2]} |", f"| B4 crypto stand-in | {S(b4)[0]} | {S(b4)[1]} | {S(b4)[2]} |",
          f"| CBOMkit-theia + adapter | {tp} | {fp} | {fn} |", f"| CBOMkit-theia + adapter, no self-signed rule | {tp2} | {fp2} | {fn2} |", "",
          "Per class (theia): " + ", ".join(f"{c} {v[0]}/{v[1]}/{v[2]}" for c, v in per.items()) + " (TP/FP/FN). "
          f"Dropping the self-signed rule changes the false positives from {fp} to {fp2}: Theia's CBOM has no CA flag, so that rule cannot exclude the self-signed CA certificate every bundle carries.",
          f"Theia reads OpenSSL configuration files, not the benchmark's key-value TLS config ({config_c05} config-based C05 findings in the ground truth)."]
    (OUT / "cbomkit_theia.md").write_text("\n".join(md) + "\n")
    print("\n".join(md))


if __name__ == "__main__":
    main()

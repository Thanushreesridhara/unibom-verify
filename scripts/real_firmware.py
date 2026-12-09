"""Real-firmware evaluation on public OpenWrt images (small, manually auditable; NOT a detection rate).

    python scripts/real_firmware.py --label v1     # writes results/real_firmware_<label>.json and .md

Images are downloaded by hand into data/real/firmware (see results/real_firmware_*.md for the exact URLs and SHA-256).
Experiments (ground truth never comes from the tool under test):
  R1 self-consistency: Syft's SBOM of a rootfs, verified against that same rootfs; any CONFIRMED/REVIEW finding is a
     false alarm by construction.
  R2 version drift: the SBOM of OpenWrt 23.05.0 verified against the 23.05.5 rootfs. Truth = diff of the two
     `usr/lib/opkg/status` files (parsed here, independent of Syft and of UniBOM).
  R3 mutation: seeded faults injected into the real 23.05.5 SBOM (components removed / ghost components added /
     versions changed); truth is known by construction.
"""
from __future__ import annotations

import argparse
import json
import random
import re
import subprocess
import sys
import warnings
from collections import Counter
from pathlib import Path

warnings.filterwarnings("ignore")
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from unibom.normalize import norm_name  # noqa: E402
from unibom.unpack import Unsupported, unpack  # noqa: E402
from unibom.verify import verify  # noqa: E402

FW = ROOT / "data/real/firmware"
BUNDLES = ROOT / "data/real/bundles"
IMAGES = {
    "x86-23.05.5": "openwrt-23.05.5-x86-64-generic-squashfs-rootfs.img.gz",
    "x86-23.05.0": "openwrt-23.05.0-x86-64-generic-squashfs-rootfs.img.gz",
    "ath79-23.05.5": "openwrt-23.05.5-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin",
}


def opkg_status(rootfs: Path) -> dict:
    """Independent ground truth: package -> version from the opkg status file."""
    p = rootfs / "usr/lib/opkg/status"
    out = {}
    if p.is_file():
        for para in p.read_text(errors="replace").split("\n\n"):
            f = dict(l.split(": ", 1) for l in para.splitlines() if ": " in l and not l.startswith(" "))
            if f.get("Package") and f.get("Version"):
                out[norm_name(f["Package"])] = f["Version"]
    return out


def syft_packages(rootfs: Path) -> list[dict]:
    r = subprocess.run(["syft", f"dir:{rootfs}", "-o", "cyclonedx-json", "-q"], capture_output=True, text=True)
    comps = json.loads(r.stdout)["components"]
    return [c for c in comps if any(p["name"] == "syft:package:type" and p["value"] == "deb" for p in c.get("properties", []))]


def write_bundle(b: Path, comps: list[dict]) -> None:
    (b / "bom").mkdir(parents=True, exist_ok=True)
    clean = [{"type": "library", "name": c["name"], "version": c["version"], "bom-ref": c.get("bom-ref", c["name"])} for c in comps]
    (b / "bom/sbom.cdx.json").write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": clean}))


SBOM_CLASSES = {"C01", "C02", "C03", "C04", "C12"}


def findings(b: Path):
    rep = verify(b, None, None)
    return rep, [(f.cls, f.subject.split(":", 1)[-1], f.status) for f in rep.findings]


def sbom_only(fs):
    """Findings about package claims (SBOM classes); crypto/model findings are real device observations, listed apart."""
    return [x for x in fs if x[0] in SBOM_CLASSES]


def prf(tp, fp, fn):
    p = tp / (tp + fp) if tp + fp else None
    r = tp / (tp + fn) if tp + fn else None
    return {"tp": tp, "fp": fp, "fn": fn, "precision": p, "recall": r}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--label", required=True)
    a = ap.parse_args()
    res = {"label": a.label, "unpack": {}, "r1_self_consistency": {}, "r2_drift": {}, "r3_mutation": {}}
    rootfs = {}
    for k, img in IMAGES.items():
        b = BUNDLES / k
        try:
            res["unpack"][k] = unpack(FW / img, b)
            rootfs[k] = b
        except Unsupported as e:
            res["unpack"][k] = {"unsupported": str(e)}

    # R1
    for k, b in rootfs.items():
        comps = syft_packages(b / "rootfs")
        write_bundle(b, comps)
        rep, fs = findings(b)
        pf = sbom_only(fs)
        entry = {
            "declared_packages": len(comps), "opkg_status_packages": len(opkg_status(b / "rootfs")),
            "package_false_alarms_confirmed_or_review": sum(1 for _, _, s in pf if s != "UNVERIFIABLE"),
            "package_unverifiable": sum(1 for _, _, s in pf if s == "UNVERIFIABLE"),
            "other_findings_on_device": {f"{c}/{s}": n for (c, s), n in Counter((c, s) for c, _, s in fs if c not in SBOM_CLASSES).items()},
        }
        raw = subprocess.run(["syft", f"dir:{b / 'rootfs'}", "-o", "cyclonedx-json", "-q"], capture_output=True, text=True).stdout
        (b / "bom/sbom.cdx.json").write_text(raw)       # full, raw Syft SBOM (all component kinds)
        _, fs2 = findings(b)
        pf2 = sbom_only(fs2)
        entry["full_syft_sbom"] = {"components": len(json.loads(raw)["components"]),
                                   "false_alarms_confirmed_or_review": sum(1 for _, _, s in pf2 if s != "UNVERIFIABLE"),
                                   "unverifiable": sum(1 for _, _, s in pf2 if s == "UNVERIFIABLE"),
                                   "by_class_status": {f"{c}/{s}": n for (c, s), n in Counter((c, s) for c, _, s in pf2).items()}}
        res["r1_self_consistency"][k] = entry

    # R2 drift
    old, new = BUNDLES / "x86-23.05.0", BUNDLES / "x86-23.05.5"
    if old in rootfs.values() and new in rootfs.values():
        o, n = opkg_status(old / "rootfs"), opkg_status(new / "rootfs")
        truth = {("C01", p) for p in o if p not in n} | {("C03", p) for p in n if p not in o} | \
                {("C02", p) for p in o if p in n and o[p] != n[p]}
        write_bundle(new, [{"name": p, "version": v} for p, v in o.items()])      # declared = old release
        _, fs = findings(new)
        pred = {(c, s) for c, s, st in sbom_only(fs) if st != "UNVERIFIABLE"}
        res["r2_drift"] = {"truth": len(truth), "truth_by_class": dict(Counter(c for c, _ in truth)),
                           **prf(len(truth & pred), len(pred - truth), len(truth - pred)),
                           "unverifiable": sum(1 for *_, st in sbom_only(fs) if st == "UNVERIFIABLE"),
                           "fn_examples": sorted(truth - pred)[:5], "fp_examples": sorted(pred - truth)[:5]}

    # R3 mutation (seeded)
    if new in rootfs.values():
        rng = random.Random(7)
        n = opkg_status(new / "rootfs")
        names = sorted(n)
        removed = set(rng.sample(names, 15))
        bumped = set(rng.sample([x for x in names if x not in removed], 15))
        decl = [{"name": p, "version": ("9.9.9-r0" if p in bumped else n[p])} for p in names if p not in removed]
        decl += [{"name": f"ghost-pkg-{i}", "version": "1.0"} for i in range(15)]
        write_bundle(new, decl)
        truth = {("C03", p) for p in removed} | {("C02", p) for p in bumped} | {("C01", f"ghost-pkg-{i}") for i in range(15)}
        _, fs = findings(new)
        pred = {(c, s) for c, s, st in sbom_only(fs) if st != "UNVERIFIABLE"}
        res["r3_mutation"] = {"truth": len(truth), **prf(len(truth & pred), len(pred - truth), len(truth - pred)),
                              "unverifiable": sum(1 for *_, st in sbom_only(fs) if st == "UNVERIFIABLE")}

    out = ROOT / "results"
    (out / f"real_firmware_{a.label}.json").write_text(json.dumps(res, indent=1, default=str))
    L = [f"# Real-firmware evaluation ({a.label}); OpenWrt images, small sample, not a detection rate", "",
         "Images (public, downloads.openwrt.org): " + ", ".join(IMAGES.values()),
         "Ground truth is independent of UniBOM: R1 has none (any alarm on Syft's own SBOM is false), R2 parses the two",
         "`usr/lib/opkg/status` files, R3 is mutation by construction (seed 7). Values come from `scripts/real_firmware.py`.", "",
         "## Unpacking", "", "```json", json.dumps(res["unpack"], indent=1), "```", "",
         "## R1 self-consistency (Syft SBOM vs the same rootfs)", "", "```json", json.dumps(res["r1_self_consistency"], indent=1), "```", "",
         "## R2 version drift (SBOM of 23.05.0 vs 23.05.5 rootfs)", "", "```json", json.dumps(res["r2_drift"], indent=1, default=str), "```", "",
         "## R3 mutation of the real SBOM", "", "```json", json.dumps(res["r3_mutation"], indent=1), "```", ""]
    (out / f"real_firmware_{a.label}.md").write_text("\n".join(L))
    print("\n".join(L[8:]))


if __name__ == "__main__":
    main()

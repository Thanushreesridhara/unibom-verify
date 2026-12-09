"""Held-out real image from a non-OpenWrt family: Ubuntu Base 22.04.5 (arm64, dpkg-based) root filesystem tarball.

    python scripts/heldout_image.py      # run ONCE after the git tag rules-frozen-v3; refuses to run twice

Protocol: this script and the seed (7, same as the OpenWrt mutation experiment) are fixed before the run; the rules in
unibom/ are those of tag rules-frozen-v2 and are not changed afterwards. Results are reported as they come out.
H1 self-consistency: Syft's SBOM of the rootfs verified against the same rootfs (any non-UNVERIFIABLE package finding is
   a false alarm by construction).
H2 mutation: seeded faults injected into the dpkg package list (15 removed -> C03, 15 version-bumped -> C02, 15 ghost
   packages -> C01). Ground truth is independent of UniBOM: it comes from parsing var/lib/dpkg/status here.
Image: https://cdimage.ubuntu.com/ubuntu-base/releases/22.04/release/ubuntu-base-22.04.5-base-arm64.tar.gz
"""
import hashlib
import json
import random
import subprocess
import sys
import time
import warnings
from collections import Counter
from pathlib import Path

warnings.filterwarnings("ignore")
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from unibom.normalize import norm_name  # noqa: E402
from unibom.unpack import unpack  # noqa: E402
from unibom.verify import verify  # noqa: E402

IMG = ROOT / "data/real/heldout/ub.tar.gz"
B = ROOT / "data/real/heldout/bundle"
OUT = ROOT / "results/heldout_v3"
SBOM_CLASSES = {"C01", "C02", "C03", "C04", "C12"}


def dpkg_status(rootfs: Path) -> dict:
    out = {}
    for para in (rootfs / "var/lib/dpkg/status").read_text(errors="replace").split("\n\n"):
        f = dict(l.split(": ", 1) for l in para.splitlines() if ": " in l and not l.startswith(" "))
        if f.get("Package") and f.get("Version") and "installed" in f.get("Status", ""):
            out[norm_name(f["Package"])] = f["Version"]
    return out


def write_sbom(comps):
    (B / "bom").mkdir(parents=True, exist_ok=True)
    (B / "bom/sbom.cdx.json").write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": [
        {"type": "library", "name": c["name"], "version": c["version"], "bom-ref": c["name"],
         "purl": f"pkg:deb/ubuntu/{c['name']}@{c['version']}"} for c in comps]}))


def pkg_findings():
    rep = verify(B, None, None)
    return rep, [(f.cls, f.subject.split(":", 1)[-1], f.status) for f in rep.findings if f.cls in SBOM_CLASSES]


def main():
    if OUT.with_suffix(".json").exists():
        sys.exit("refusing: the held-out image was already evaluated (run-once rule)")
    tag = subprocess.run(["git", "rev-parse", "rules-frozen-v3"], capture_output=True, text=True, cwd=ROOT)
    if tag.returncode:
        sys.exit("refusing: tag rules-frozen-v3 does not exist")
    if subprocess.run(["git", "diff", "--quiet", "rules-frozen-v3", "--", "unibom"], cwd=ROOT).returncode:
        sys.exit("refusing: unibom/ changed since rules-frozen-v3")
    res = {"image": "ubuntu-base-22.04.5-base-arm64.tar.gz", "sha256": hashlib.sha256(IMG.read_bytes()).hexdigest(),
           "rules_tag_commit": tag.stdout.strip()}
    res["unpack"] = unpack(IMG, B)
    rootfs = B / "rootfs"
    status = dpkg_status(rootfs)
    res["dpkg_packages"] = len(status)

    # H1: Syft's SBOM of this rootfs vs the same rootfs (deb packages only)
    raw = subprocess.run(["syft", f"dir:{rootfs}", "-o", "cyclonedx-json", "-q"], capture_output=True, text=True).stdout
    comps = [{"name": c["name"], "version": c["version"]} for c in json.loads(raw)["components"]
             if any(p["name"] == "syft:package:type" and p["value"] == "deb" for p in c.get("properties", []))]
    write_sbom(comps)
    t0 = time.perf_counter()
    _, fs = pkg_findings()
    res["h1_self_consistency"] = {"declared_packages": len(comps), "verify_s": time.perf_counter() - t0,
                                  "false_alarms_confirmed_or_review": sum(1 for *_, s in fs if s != "UNVERIFIABLE"),
                                  "unverifiable": sum(1 for *_, s in fs if s == "UNVERIFIABLE"),
                                  "examples": [list(x) for x in fs if x[2] != "UNVERIFIABLE"][:5]}

    # H2: seeded mutation of the dpkg-status package list
    rng = random.Random(7)
    names = sorted(status)
    removed = set(rng.sample(names, 15))
    bumped = set(rng.sample([x for x in names if x not in removed], 15))
    decl = [{"name": p, "version": "9.9.9" if p in bumped else status[p]} for p in names if p not in removed]
    decl += [{"name": f"ghost-pkg-{i}", "version": "1.0"} for i in range(15)]
    write_sbom(decl)
    truth = {("C03", p) for p in removed} | {("C02", p) for p in bumped} | {("C01", f"ghost-pkg-{i}") for i in range(15)}
    _, fs = pkg_findings()
    pred = {(c, s) for c, s, st in fs if st != "UNVERIFIABLE"}
    tp, fp, fn = len(truth & pred), len(pred - truth), len(truth - pred)
    res["h2_mutation"] = {"truth": len(truth), "tp": tp, "fp": fp, "fn": fn,
                          "unverifiable": sum(1 for *_, s in fs if s == "UNVERIFIABLE"),
                          "fn_examples": sorted(truth - pred)[:5], "fp_examples": sorted(pred - truth)[:5],
                          "by_class_truth": dict(Counter(c for c, _ in truth)), "by_class_found": dict(Counter(c for c, _ in truth & pred))}
    OUT.with_suffix(".json").write_text(json.dumps(res, indent=1, default=str))
    L = ["# Held-out real image (non-OpenWrt): Ubuntu Base 22.04.5 arm64; single run after tag rules-frozen-v3", "",
         "Reported as it came out; no rule was changed before or after. Small sample (one image), not a detection rate.", "",
         "```json", json.dumps(res, indent=1, default=str), "```"]
    OUT.with_suffix(".md").write_text("\n".join(L) + "\n")
    print("\n".join(L))


if __name__ == "__main__":
    main()

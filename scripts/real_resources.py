"""Wall-clock time and peak memory on real root filesystems (OpenWrt x3, python:3.12-slim).

    python scripts/real_resources.py        # writes results/real_resources.json and .md

Each measurement runs in a fresh child process; peak memory is the child's ru_maxrss (kernel high-water mark).
The declared SBOM is Syft's own SBOM of the same rootfs (self-consistency input, so findings are not faults to
detect; the point is cost). Nothing is executed or loaded from the images.
"""
from __future__ import annotations

import json
import os
import resource
import shutil
import statistics
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
FW, RB = ROOT / "data/real/firmware", ROOT / "data/real/bundles"
TARGETS = {
    "openwrt-23.05.5-x86-64": ("image", "openwrt-23.05.5-x86-64-generic-squashfs-rootfs.img.gz"),
    "openwrt-23.05.0-x86-64": ("image", "openwrt-23.05.0-x86-64-generic-squashfs-rootfs.img.gz"),
    "openwrt-23.05.5-ath79": ("image", "openwrt-23.05.5-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin"),
    "python-3.12-slim": ("rootfs", ROOT / "data/real/rootfs"),
    "ubuntu-base-22.04.5-arm64": ("rootfs", ROOT / "data/real/heldout/bundle/rootfs"),   # the held-out image's tree (only its SBOM is mutated)
}
WORK = ROOT / "data/real/resource_bundles"
REPEATS = 3


def child(code: str, *args: str) -> dict:
    """Run python -c code in a fresh process; return its JSON stdout plus wall time and peak RSS (MiB)."""
    t0 = time.perf_counter()
    p = subprocess.Popen([sys.executable, "-c", code, *args], stdout=subprocess.PIPE, text=True, cwd=ROOT,
                         env={**os.environ, "PYTHONPATH": str(ROOT)})
    out, _ = p.communicate()
    wall = time.perf_counter() - t0
    r = resource.getrusage(resource.RUSAGE_CHILDREN)   # cumulative max over children so far: see peak_of()
    return {"out": json.loads(out) if out.strip() else None, "wall_s": wall, "rc": p.returncode}


# the child reports its own peak RSS so that each measurement is independent of earlier children
VERIFY = ("import json,resource,sys,time\nfrom unibom.verify import verify\nt=time.perf_counter()\n"
          "r=verify(sys.argv[1],None,None)\ndt=time.perf_counter()-t\n"
          "print(json.dumps({'s':dt,'rss_mib':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss/1024,'findings':len(r.findings)}))")
UNPACK = ("import json,resource,sys,time\nfrom pathlib import Path\nfrom unibom.unpack import unpack\nt=time.perf_counter()\n"
          "unpack(Path(sys.argv[1]),Path(sys.argv[2]))\ndt=time.perf_counter()-t\n"
          "print(json.dumps({'s':dt,'rss_mib':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss/1024}))")


def syft_time(rootfs: Path) -> dict:
    t0 = time.perf_counter()
    raw = subprocess.run(["/usr/bin/time", "-f", "%M", "syft", f"dir:{rootfs}", "-o", "cyclonedx-json", "-q"],
                         capture_output=True, text=True)
    return {"s": time.perf_counter() - t0, "rss_mib": int(raw.stderr.strip().splitlines()[-1]) / 1024, "sbom": raw.stdout}


def main():
    res = {}
    WORK.mkdir(parents=True, exist_ok=True)
    for name, (kind, src) in TARGETS.items():
        b = WORK / name
        (b / "bom").mkdir(parents=True, exist_ok=True)
        entry = {}
        if kind == "image":
            u = []
            for _ in range(REPEATS):
                shutil.rmtree(WORK / f"_unpack_{name}", ignore_errors=True)
                u.append(child(UNPACK, str(FW / src), str(WORK / f"_unpack_{name}")))
            entry["unpack_s_median"] = statistics.median(x["out"]["s"] for x in u)
            entry["unpack_peak_rss_mib"] = max(x["out"]["rss_mib"] for x in u)
            rootfs = WORK / f"_unpack_{name}" / "rootfs"
        else:
            rootfs = Path(src)
        if (b / "rootfs").is_symlink() or (b / "rootfs").exists():
            (b / "rootfs").unlink()
        (b / "rootfs").symlink_to(rootfs)
        sy = [syft_time(rootfs) for _ in range(REPEATS)]
        (b / "bom/sbom.cdx.json").write_text(sy[0]["sbom"])
        v = [child(VERIFY, str(b)) for _ in range(REPEATS)]
        entry.update({
            "files": sum(len(f) for _, _, f in os.walk(rootfs)),
            "sbom_entries": len(json.loads(sy[0]["sbom"])["components"]),
            "verify_s_median": statistics.median(x["out"]["s"] for x in v),
            "verify_peak_rss_mib": max(x["out"]["rss_mib"] for x in v),
            "syft_s_median": statistics.median(x["s"] for x in sy),
            "syft_peak_rss_mib": max(x["rss_mib"] for x in sy),
        })
        res[name] = entry
        print(name, entry, flush=True)
    out = ROOT / "results"
    (out / "real_resources.json").write_text(json.dumps(res, indent=1))
    L = ["# Real rootfs: time and peak memory", "",
         "Declared SBOM = Syft's own SBOM of the same rootfs; 3 repeats, median time, max peak RSS. UniBOM time is `verify()` only "
         "(extraction + rules); unpack is measured separately for the OpenWrt images. Syft time includes process start-up and UniBOM time does not, so the two are not like-for-like; peak memory is the whole child process (Python interpreter and imports included). `--` = the rootfs was exported from a container, no unpack step.", "",
         "| Rootfs | Files | SBOM entries | Unpack s | Unpack MiB | UniBOM verify s | UniBOM MiB | Syft s | Syft MiB |", "|---|---|---|---|---|---|---|---|---|"]
    for n, e in res.items():
        L.append(f"| {n} | {e['files']} | {e['sbom_entries']} | {'--' if 'unpack_s_median' not in e else format(e['unpack_s_median'], '.2f')} | {'--' if 'unpack_s_median' not in e else format(e['unpack_peak_rss_mib'], '.0f')} | "
                 f"{e['verify_s_median']:.2f} | {e['verify_peak_rss_mib']:.0f} | {e['syft_s_median']:.2f} | {e['syft_peak_rss_mib']:.0f} |")
    (out / "real_resources.md").write_text("\n".join(L) + "\n")


if __name__ == "__main__":
    main()

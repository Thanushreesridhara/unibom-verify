"""Comparison with the firmware analyser EMBA (plan: docs/SPEC.md, "Firmware-analyser comparison").

EMBA's CycloneDX SBOM of a root filesystem is diffed against the declared SBOM with the same code as
baseline B1 (Syft). Static analysis only: the container gets no network and no privileges, the firmware is
mounted read-only and the emulation modules are left out of the profile.

    python3 -m scripts.emba_compare scan ROOTFS OUTDIR    # one EMBA run (for checking the setup)
    python3 -m scripts.emba_compare run                   # the comparison; each input is run once
"""
from __future__ import annotations

import json
import re
import shutil
import statistics
import subprocess
import sys
import time
from pathlib import Path

from scripts.real_firmware import opkg_status
from unibom.bomio import parse_purl
from unibom.normalize import norm_name

REPO = Path(__file__).resolve().parent.parent
EMBA = REPO / "data/real/tools/emba"
IMAGE = "embeddedanalyzer/emba:2.0.5a"
SBOM = "SBOM/EMBA_cyclonedx_sbom.json"
WORK = REPO / "data/real/emba"                    # gitignored
OUT = REPO / "results/emba"
SCORED = ("C01", "C02", "C03")
ROUTERS = ("x86-23.05.5", "x86-23.05.0", "ath79-23.05.5")
EMULATION = ("S115", "S116")
PROFILE = "scan-profiles/unibom-sbom.emba"     # EMBA only loads profiles from this folder of its checkout


def make_profile() -> Path:
    """EMBA's SBOM profile without the emulation modules."""
    out = EMBA / PROFILE
    text = (EMBA / "scan-profiles/default-sbom.emba").read_text()
    lines = [ln for ln in text.splitlines() if not any(f'"{m}"' in ln for m in EMULATION)]
    text = "\n".join(lines) + "\n"
    text = re.sub(r"(?m)^export SILENT=1$", "export SILENT=0", text)
    text = re.sub(r"(?m)^export HTML=1$", "export HTML=0", text)
    assert not any(m in text for m in EMULATION)
    out.write_text(text)
    return out


def docker_cmd(rootfs: Path, logs: Path, name: str, nvd: Path) -> list[str]:
    return [
        "docker", "run", "--rm", "--name", name, "--network", "none", "--tmpfs", "/tmp:exec",
        "-v", f"{EMBA.resolve()}:/emba:ro",
        "-v", f"{rootfs.resolve()}:/firmware:ro",
        "-v", f"{logs.resolve()}:/logs",
        "-v", f"{nvd.resolve()}:/external/nvd-json-data-feeds:ro",
        "-e", "USER=root", "-w", "/emba", "--entrypoint", "/bin/bash", IMAGE,
        # the final chmod lets the host user read the logs the container wrote as root
        "-c", f"./emba -l /logs -f /firmware -i -p ./{PROFILE}; rc=$?; chmod -R a+rwX /logs; exit $rc",
    ]


def scan(rootfs: Path, outdir: Path, timeout: int = 1800) -> dict:
    """One EMBA run. Returns exit code, seconds and the SBOM path (None if EMBA wrote none)."""
    logs = outdir / "logs"
    logs.mkdir(parents=True)
    make_profile()
    # EMBA's host-side wrapper copies the input here before it starts the container; symlinks stay symlinks
    shutil.copytree(rootfs, logs / "firmware" / "rootfs", symlinks=True)
    # EMBA refuses to start without its CVE data. Only the SBOM is used here, so an empty placeholder stands in.
    nvd = outdir / "nvd-placeholder"
    nvd.mkdir()
    (nvd / "README.md").write_text("placeholder: no CVE data\n")
    name = f"emba-{outdir.name}"
    start = time.time()
    with open(outdir / "emba.out", "w") as fh:
        try:
            rc = subprocess.run(docker_cmd(rootfs, logs, name, nvd), stdout=fh,
                                stderr=subprocess.STDOUT, timeout=timeout).returncode
        except subprocess.TimeoutExpired:
            subprocess.run(["docker", "rm", "-f", name], capture_output=True)
            rc = "timeout"
    sbom = logs / SBOM
    return {"exit": rc, "seconds": round(time.time() - start, 1), "sbom": str(sbom) if sbom.is_file() else None}


def score(found: set, truth: set) -> dict:
    return {"tp": len(found & truth), "fp": len(found - truth), "fn": len(truth - found)}


def diff_against(bundle: Path, emba_sbom: dict) -> set:
    """Baseline B1's own diff, fed with EMBA's inventory instead of Syft's: {(class, subject)}."""
    from bench import baselines
    original = baselines._syft_sbom
    baselines._syft_sbom = lambda _bundle: emba_sbom
    try:
        return {(c, s) for c, s, _ in baselines.b1_syft_diff(bundle, True)}
    finally:
        baselines._syft_sbom = original


def opkg_inventory(emba_sbom: dict) -> dict:
    """{package: version} of the opkg entries in an EMBA SBOM."""
    out = {}
    for c in emba_sbom.get("components", []):
        pu = parse_purl(c.get("purl"))
        if pu and pu[0] in ("opkg", "ipk"):
            out[norm_name(pu[1])] = pu[2] or c.get("version", "")
    return out


def drift_diff(declared: dict, device: dict) -> set:
    return ({("C01", p) for p in declared if p not in device} | {("C03", p) for p in device if p not in declared}
            | {("C02", p) for p in declared if p in device and declared[p] != device[p]})


def once(rootfs: Path, name: str) -> dict:
    """Run EMBA on an input, or return the record of the one run already made."""
    record = WORK / name / "run.json"
    if record.is_file():
        return json.loads(record.read_text())
    if (WORK / name).exists():
        sys.exit(f"refusing: {WORK / name} holds an unfinished run; look at it before deleting it")
    result = scan(rootfs, WORK / name)
    record.write_text(json.dumps(result))
    shutil.rmtree(WORK / name / "logs" / "firmware", ignore_errors=True)      # the copy of the input
    print(name, result, flush=True)
    return result


def repair_purls(sbom: dict) -> dict:
    """EMBA can write ``name@1.0&distro=x``, with no ``?`` before the qualifiers; the version would swallow them."""
    for c in sbom.get("components", []):
        pu = c.get("purl") or ""
        if "&" in pu and "?" not in pu:
            c["purl"] = pu.replace("&", "?", 1)
    return sbom


def load_sbom(result: dict) -> dict | None:
    return repair_purls(json.loads(Path(result["sbom"]).read_text())) if result["sbom"] else None


def run() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    totals = {t: {"tp": 0, "fp": 0, "fn": 0} for t in SCORED}
    failed, seconds = [], []
    for b in sorted((REPO / "bench/data_v5").glob("test-*")):
        result = once(b / "rootfs", b.name)
        sbom = load_sbom(result)
        truth = {(x["class"], x["subject"]) for x in json.loads((b / "truth.json").read_text())["truth"]
                 if x["class"] in SCORED}
        if sbom is None:
            failed.append(b.name)
        else:
            seconds.append(result["seconds"])
        found = diff_against(b, sbom) if sbom else set()
        for c in SCORED:
            for k, v in score({x for x in found if x[0] == c}, {x for x in truth if x[0] == c}).items():
                totals[c][k] += v
    routers, inventories = {}, {}
    for name in ROUTERS:
        rootfs = REPO / "data/real/bundles" / name / "rootfs"
        result = once(rootfs, name)
        sbom = load_sbom(result)
        truth = opkg_status(rootfs)
        found = opkg_inventory(sbom) if sbom else {}
        inventories[name] = found
        routers[name] = {"seconds": result["seconds"], "failed": sbom is None, "installed": len(truth),
                         "listed": sum(p in found for p in truth),
                         "listed_with_right_version": sum(found.get(p) == v for p, v in truth.items()),
                         "not_installed_but_listed": sum(p not in truth for p in found)}
    old, new = (opkg_status(REPO / "data/real/bundles" / n / "rootfs") for n in ("x86-23.05.0", "x86-23.05.5"))
    expected = drift_diff(old, new)
    drift = {"expected": len(expected), **score(drift_diff(old, inventories["x86-23.05.5"]), expected)}
    git = subprocess.run(["git", "-C", str(EMBA), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    res = {"emba_commit": git, "image": IMAGE, "synthetic": {"devices": len(seconds) + len(failed), "failed": failed,
           "per_class": totals, "median_seconds": statistics.median(seconds) if seconds else None},
           "routers": routers, "drift_23.05.0_to_23.05.5": drift}
    (OUT / "emba_compare.json").write_text(json.dumps(res, indent=1))
    (OUT / "emba_compare.md").write_text(summary(res))
    print(summary(res))


def summary(res: dict) -> str:
    others = {n: json.loads((REPO / f"results/v5/test/{n}_test.json").read_text())["per_class"]
              for n in ("unibom", "b1_normalized")}
    cell = lambda d: f"{d.get('tp', 0)} / {d.get('fp', 0)} / {d.get('fn', 0)}"
    sy = res["synthetic"]
    lines = ["# EMBA compared with UniBOM-Verify", "",
             f"EMBA commit `{res['emba_commit'][:12]}`, image `{res['image']}`, static SBOM modules only. EMBA does not read",
             "a declared BOM: its SBOM is diffed against the declared one with the code of baseline B1 (docs/SPEC.md).",
             "EMBA writes some package URLs without the `?` before their qualifiers; this is repaired before scoring. The",
             "first scoring did not do that and wrongly counted every OpenWrt version as different. EMBA was not re-run.", "",
             f"## Synthetic test split ({sy['devices']} devices, {len(sy['failed'])} failed runs): found / false / missed", "",
             "| Class | EMBA + diff | Syft + diff (B1) | UniBOM-Verify |", "|---|---|---|---|"]
    for c in SCORED:
        lines.append(f"| {c} | {cell(sy['per_class'][c])} | {cell(others['b1_normalized'].get(c, {}))} | "
                     f"{cell(others['unibom'].get(c, {}))} |")
    lines += ["", f"Median EMBA time per device: {sy['median_seconds']} s.", "", "## OpenWrt root filesystems", "",
              "Ground truth is the `opkg` status file of each image.", "",
              "| Image | Installed | Listed by EMBA | With the right version | Listed but not installed | Seconds |",
              "|---|---|---|---|---|---|"]
    for n, r in res["routers"].items():
        lines.append(f"| {n} | {r['installed']} | {r['listed']} | {r['listed_with_right_version']} | "
                     f"{r['not_installed_but_listed']} | {r['seconds']} |")
    d = res["drift_23.05.0_to_23.05.5"]
    lines += ["", f"Stale-SBOM drift (23.05.0 list against the 23.05.5 filesystem), {d['expected']} true differences: "
                  f"EMBA + diff found {d['tp']}, with {d['fp']} false and {d['fn']} missed."]
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "scan":
        print(scan(Path(sys.argv[2]), Path(sys.argv[3])))
    elif sys.argv[1:] == ["run"]:
        run()
    else:
        sys.exit(__doc__)
